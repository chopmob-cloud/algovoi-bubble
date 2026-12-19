# SPDX-License-Identifier: Apache-2.0
"""Tests for the Perishable Habitat Quorum overlay (v0.9.0)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import era_quorum as EQ
import shred_intent as SI
import sign_binding as SB

SUITE = "bubble-test-v1"
HABITAT = bytes(range(32))
ERA = 7
CHAIN_EPOCH = 20
NOW = 20
MAC_KEY = b"bubble-test-journal-mac-key-0123456789"


class QuorumTests(unittest.TestCase):
    def _member(self, i, domain=None, lineage=None):
        classical = SB.new_key()
        pqc = SB.new_pqc_key()
        vid = f"v{i}"
        entry = EQ.QuorumPublicKey(
            classical=classical.public_key(),
            pqc=pqc.public_key(),
            domain=domain if domain is not None else f"domain-{i}",
            lineage=lineage if lineage is not None else f"lineage-{i}",
        )
        return {
            "id": vid,
            "classical": classical,
            "pqc": pqc,
            "entry": entry,
            "domain": entry.domain,
            "lineage": entry.lineage,
        }

    def _registry(self, members):
        return {m["id"]: m["entry"] for m in members}

    def _breath(self, member, *, era=ERA, habitat=HABITAT, chain_epoch=CHAIN_EPOCH,
                expiry=CHAIN_EPOCH + 2, counter=1, suite=SUITE, purpose="quorum"):
        return EQ.sign_breath(
            member["classical"], member["pqc"],
            verifier_id=member["id"], domain=member["domain"], lineage=member["lineage"],
            suite_id=suite, era=era, habitat_digest=habitat, chain_epoch=chain_epoch,
            expiry=expiry, counter=counter, purpose=purpose,
        )

    def _journal(self, td, name="breath-journal.jsonl"):
        return EQ.BreathJournal(Path(td) / name, mac_key=MAC_KEY)

    def test_two_distinct_domain_breaths_and_counter_replay(self):
        members = [self._member(1), self._member(2)]
        registry = self._registry(members)
        breaths = [self._breath(m) for m in members]
        with tempfile.TemporaryDirectory() as td:
            journal = self._journal(td)
            accepted = EQ.certify_breaths(
                breaths, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                journal=journal,
            )
            self.assertEqual([b["verifier_id"] for b in accepted], ["v1", "v2"])
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.certify_breaths(
                    breaths, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                    habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                    journal=journal,
                )
            next_breaths = [self._breath(m, counter=2) for m in members]
            EQ.certify_breaths(
                next_breaths, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                journal=journal,
            )

    def test_breath_fields_bound_and_tamper_refused(self):
        m = self._member(1)
        registry = self._registry([m])
        good = self._breath(m)
        for change in ("epoch", "habitat", "suite", "sig"):
            breath = dict(good)
            if change == "epoch":
                breath["era"] = ERA + 1
            elif change == "habitat":
                breath["habitat_digest"] = (b"x" * 32).hex()
            elif change == "suite":
                breath["suite_id"] = "other-suite"
            else:
                sig = bytearray(base64.b64decode(breath["classical_sig"]))
                sig[-1] ^= 1
                breath["classical_sig"] = base64.b64encode(bytes(sig)).decode("ascii")
            with self.assertRaises(EQ.QuorumValidationError, msg=change):
                EQ.verify_breath(
                    breath, registry=registry, suite_id=SUITE, era=ERA,
                    habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                )
        extra = dict(good)
        extra["padding"] = "AAAA"
        with self.assertRaises(EQ.QuorumValidationError):
            EQ.verify_breath(
                extra, registry=registry, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
            )
        with tempfile.TemporaryDirectory() as td:
            journal = EQ.BreathJournal(Path(td) / "extra.jsonl", mac_key=MAC_KEY)
            with self.assertRaises(EQ.QuorumValidationError):
                journal.consume(
                    [extra], chain_epoch=CHAIN_EPOCH, now_epoch=NOW
                )
            self.assertFalse(journal.path.exists())
            duplicate_batch = EQ.BreathJournal(Path(td) / "dupe.jsonl", mac_key=MAC_KEY)
            with self.assertRaises(EQ.QuorumValidationError):
                duplicate_batch.consume(
                    [good, good], chain_epoch=CHAIN_EPOCH, now_epoch=NOW
                )
            self.assertFalse(duplicate_batch.path.exists())
            self.assertFalse(duplicate_batch.stale)

    def test_resigned_chain_epoch_mismatch_refused(self):
        m = self._member(1)
        registry = self._registry([m])
        breath = self._breath(m, chain_epoch=CHAIN_EPOCH + 1, expiry=CHAIN_EPOCH + 3)
        with self.assertRaises(EQ.QuorumValidationError):
            EQ.verify_breath(
                breath, registry=registry, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=CHAIN_EPOCH,
            )

    def test_expired_and_unregistered_refused(self):
        m = self._member(1)
        registry = self._registry([m])
        expired = self._breath(m, expiry=CHAIN_EPOCH)
        with self.assertRaises(EQ.QuorumValidationError):
            EQ.verify_breath(
                expired, registry=registry, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH,
                now_epoch=CHAIN_EPOCH + 1,
            )
        other = self._member(9)
        breath = self._breath(other)
        with self.assertRaises(EQ.QuorumValidationError):
            EQ.verify_breath(
                breath, registry=registry, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
            )

    def test_registry_rejects_duplicate_domain_lineage_and_key(self):
        m1 = self._member(1)
        m2 = self._member(2)
        bad_domain = dict(self._registry([m1]))
        bad_domain["v2"] = EQ.QuorumPublicKey(
            classical=m2["entry"].classical, pqc=m2["entry"].pqc,
            domain=m1["domain"], lineage="lineage-2",
        )
        bad_lineage = dict(self._registry([m1]))
        bad_lineage["v2"] = EQ.QuorumPublicKey(
            classical=m2["entry"].classical, pqc=m2["entry"].pqc,
            domain="domain-2", lineage=m1["lineage"],
        )
        bad_key = dict(self._registry([m1]))
        bad_key["v2"] = EQ.QuorumPublicKey(
            classical=m1["entry"].classical, pqc=m1["entry"].pqc,
            domain="domain-2", lineage="lineage-2",
        )
        for registry in (bad_domain, bad_lineage, bad_key):
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.validate_registry(registry)

    def test_threshold_not_met_and_signal_coverage_required(self):
        members = [self._member(1), self._member(2), self._member(3)]
        registry = self._registry(members)
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.certify_breaths(
                    [self._breath(members[0])], registry=registry, threshold=2,
                    suite_id=SUITE, era=ERA, habitat_digest=HABITAT,
                    chain_epoch=CHAIN_EPOCH, now_epoch=NOW, journal=self._journal(td),
                )
            signer_priv, signer_pub = SI.sandbox_keypair()
            created = "2026-12-18T00:00:00Z"
            signals = [
                SI.sign_signal(m["classical"], verifier_id=m["id"],
                               observation_digest="obs", ledger_id="L1")
                for m in members[:2]
            ]
            intent = SI.sign_intent(
                signer_priv, intent_id="i1", era=ERA, ledger_id="L1", signals=signals,
                created_at=created, grace_days=0,
            )
            breaths = [
                self._breath(members[0], purpose=EQ.destruction_purpose("i1", "L1", intent=intent)),
                self._breath(members[2], purpose=EQ.destruction_purpose("i1", "L1", intent=intent)),
            ]
            journal = self._journal(td, "coverage.jsonl")
            decision = EQ.evaluate_with_quorum(
                [intent], [], set(), created, signer_pub, registry=registry,
                breaths=breaths, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                journal=journal,
            )
            self.assertEqual(decision["action"], "REFUSE")
            self.assertEqual(journal.last_counter, {})
            self.assertFalse(journal.path.exists())

    def test_duplicate_signer_and_same_domain_refused(self):
        m1 = self._member(1)
        m2 = self._member(2, domain=m1["domain"])
        registry = self._registry([m1, m2])
        breaths = [self._breath(m1), self._breath(m2)]
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.certify_breaths(
                    breaths, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                    habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                    journal=self._journal(td),
                )
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.certify_breaths(
                    [breaths[0], breaths[0]], registry=registry, threshold=2,
                    suite_id=SUITE, era=ERA, habitat_digest=HABITAT,
                    chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                    journal=self._journal(td),
                )

    def test_journal_fail_closed_and_torn_read(self):
        members = [self._member(1), self._member(2)]
        registry = self._registry(members)
        breaths = [self._breath(m) for m in members]
        with tempfile.TemporaryDirectory() as td:
            journal = self._journal(td)
            journal._fsync = lambda fd: (_ for _ in ()).throw(OSError("fsync failed"))
            with self.assertRaises(EQ.QuorumStaleError):
                EQ.certify_breaths(
                    breaths, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                    habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                    journal=journal,
                )
            self.assertTrue(journal.stale)
            with self.assertRaises(EQ.QuorumStaleError):
                EQ.certify_breaths(
                    breaths, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                    habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                    journal=journal,
                )
            torn = Path(td) / "torn.jsonl"
            torn.write_text("{not-json\n", encoding="utf-8")
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.certify_breaths(
                    breaths, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                    habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                    journal=EQ.BreathJournal(torn, mac_key=MAC_KEY),
                )

    def test_key_schemes_enforced(self):
        m = self._member(1)
        ed_priv = SB.new_key()
        ed_pub = ed_priv.public_key()
        with self.assertRaises(EQ.QuorumValidationError):
            EQ.sign_breath(
                self._member(2)["classical"], ed_priv, verifier_id="v9", domain="d9",
                lineage="l9", suite_id=SUITE, era=ERA, habitat_digest=HABITAT,
                chain_epoch=CHAIN_EPOCH, expiry=CHAIN_EPOCH + 2, counter=1,
            )
        bad_registry = {"v9": EQ.QuorumPublicKey(
            classical=ed_pub, pqc=ed_pub, domain="d9", lineage="l9")}
        with self.assertRaises(EQ.QuorumValidationError):
            EQ.validate_registry(bad_registry)
        with self.assertRaises(EQ.QuorumValidationError):
            EQ.validate_registry({"v1": EQ.QuorumPublicKey(
                classical=m["entry"].classical, pqc=m["entry"].classical,
                domain="d1", lineage="l1")})

    def test_ml_dsa_missing_fails_closed(self):
        m = self._member(1)
        registry = self._registry([m])
        breath = self._breath(m)
        with mock.patch.object(SB, "HYBRID_PQC_AVAILABLE", False):
            with self.assertRaises(EQ.QuorumError):
                EQ.verify_breath(
                    breath, registry=registry, suite_id=SUITE, era=ERA,
                    habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                )

    def _breaths(self, members, *, count=2, purpose):
        return [self._breath(m, purpose=purpose) for m in members[:count]]

    def test_journal_second_instance_reloads_counters(self):
        members = [self._member(1), self._member(2)]
        registry = self._registry(members)
        breaths = [self._breath(m) for m in members]
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "shared.jsonl"
            j1 = EQ.BreathJournal(path, mac_key=MAC_KEY)
            j2 = EQ.BreathJournal(path, mac_key=MAC_KEY)
            EQ.certify_breaths(
                breaths, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                journal=j1,
            )
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.certify_breaths(
                    breaths, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                    habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                    journal=j2,
                )

    def test_breath_purpose_binding_and_max_ttl(self):
        m = self._member(1)
        registry = self._registry([m])
        breath = self._breath(m, purpose="purpose-a")
        with self.assertRaises(EQ.QuorumValidationError):
            EQ.verify_breath(
                breath, registry=registry, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                purpose="purpose-b",
            )
        EQ.verify_breath(
            breath, registry=registry, suite_id=SUITE, era=ERA,
            habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
            purpose="purpose-a",
        )
        with self.assertRaises(EQ.QuorumValidationError):
            self._breath(m, expiry=CHAIN_EPOCH + EQ.MAX_BREATH_TTL + 1)
        self.assertNotEqual(
            EQ.destruction_purpose("a|b", "c", intent={"intent_id": "a|b", "ledger_id": "c", "signals": []}),
            EQ.destruction_purpose("a", "b|c", intent={"intent_id": "a", "ledger_id": "b|c", "signals": []}),
        )
        self.assertNotEqual(
            EQ.destruction_purpose("i1", "L1", intent={"intent_id": "i1", "ledger_id": "L1", "signals": []}),
            EQ.destruction_purpose("i1", "L1", intent={"intent_id": "i1", "ledger_id": "L1", "signals": [{"verifier_id": "v1"}]}),
        )

    def test_verify_rejects_overlong_ttl_breath(self):
        from unittest import mock

        m = self._member(1)
        registry = self._registry([m])
        with mock.patch.object(EQ, "MAX_BREATH_TTL", 100000):
            long_breath = self._breath(m, expiry=CHAIN_EPOCH + 5000)
        with self.assertRaises(EQ.QuorumValidationError):
            EQ.verify_breath(
                long_breath, registry=registry, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
            )

    def test_journal_refuses_when_no_os_lock_available(self):
        from unittest import mock

        m = self._member(1)
        registry = self._registry([m])
        breath = self._breath(m)
        with tempfile.TemporaryDirectory() as td:
            journal = self._journal(td)
            with mock.patch.object(EQ, "fcntl", None), mock.patch.object(EQ, "msvcrt", None):
                with self.assertRaises(EQ.QuorumStaleError):
                    journal.consume([breath])
            self.assertTrue(journal.stale)

    def test_cancelled_earlier_intent_is_not_used_for_quorum(self):
        signer_priv, signer_pub = SI.sandbox_keypair()
        members = [self._member(i) for i in (1, 2, 3, 4)]
        registry = self._registry(members)
        signals_a = [
            SI.sign_signal(m["classical"], verifier_id=m["id"],
                           observation_digest="obsA", ledger_id="L1")
            for m in members[:2]
        ]
        signals_b = [
            SI.sign_signal(m["classical"], verifier_id=m["id"],
                           observation_digest="obsB", ledger_id="L1")
            for m in members[2:]
        ]
        intent_a = SI.sign_intent(
            signer_priv, intent_id="iA", era=ERA, ledger_id="L1", signals=signals_a,
            created_at="2026-12-18T00:00:00Z", grace_days=0,
        )
        intent_b = SI.sign_intent(
            signer_priv, intent_id="iB", era=ERA, ledger_id="L1", signals=signals_b,
            created_at="2026-12-18T00:10:00Z", grace_days=0,
        )
        cancel_a = SI.sign_cancellation(
            signer_priv, intent_id="iA", reason="superseded",
            cancelled_at="2026-12-18T00:30:00Z",
        )
        now = "2026-12-18T01:00:00Z"
        with tempfile.TemporaryDirectory() as td:
            breaths_a = self._breaths(
                members[:2], purpose=EQ.destruction_purpose("iA", "L1", intent=intent_a))
            decision = EQ.evaluate_with_quorum(
                [intent_a, intent_b], [cancel_a], set(), now, signer_pub,
                registry=registry, breaths=breaths_a, threshold=2, suite_id=SUITE,
                era=ERA, habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH,
                now_epoch=NOW, journal=self._journal(td, "cancel_a.jsonl"),
            )
            self.assertEqual(decision["action"], "REFUSE")
            breaths_b = self._breaths(
                members[2:], purpose=EQ.destruction_purpose("iB", "L1", intent=intent_b))
            decision = EQ.evaluate_with_quorum(
                [intent_a, intent_b], [cancel_a], set(), now, signer_pub,
                registry=registry, breaths=breaths_b, threshold=2, suite_id=SUITE,
                era=ERA, habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH,
                now_epoch=NOW, journal=self._journal(td, "cancel_b.jsonl"),
            )
            self.assertEqual(decision["action"], "EXECUTE")

    def test_intent_selection_matches_earliest_created(self):
        signer_priv, signer_pub = SI.sandbox_keypair()
        members = [self._member(i) for i in (1, 2, 3, 4)]
        registry = self._registry(members)
        signals_a = [
            SI.sign_signal(m["classical"], verifier_id=m["id"],
                           observation_digest="obsA", ledger_id="L1")
            for m in members[:2]
        ]
        signals_b = [
            SI.sign_signal(m["classical"], verifier_id=m["id"],
                           observation_digest="obsB", ledger_id="L1")
            for m in members[2:]
        ]
        intent_a = SI.sign_intent(
            signer_priv, intent_id="iA", era=ERA, ledger_id="L1", signals=signals_a,
            created_at="2026-12-18T00:00:00Z", grace_days=0,
        )
        intent_b = SI.sign_intent(
            signer_priv, intent_id="iB", era=ERA, ledger_id="L1", signals=signals_b,
            created_at="2026-12-18T00:10:00Z", grace_days=0,
        )
        tie_a = SI.sign_intent(
            signer_priv, intent_id="tie-b", era=ERA, ledger_id="L1", signals=signals_a,
            created_at="2026-12-18T00:00:00Z", grace_days=0,
        )
        tie_b = SI.sign_intent(
            signer_priv, intent_id="tie-a", era=ERA, ledger_id="L1", signals=signals_b,
            created_at="2026-12-18T00:00:00Z", grace_days=0,
        )
        now = "2026-12-18T01:00:00Z"
        with tempfile.TemporaryDirectory() as td:
            breaths_b = self._breaths(
                members[2:], purpose=EQ.destruction_purpose("iB", "L1", intent=intent_b))
            decision = EQ.evaluate_with_quorum(
                [intent_b, intent_a], [], set(), now, signer_pub, registry=registry,
                breaths=breaths_b, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                journal=self._journal(td, "intent_b.jsonl"),
            )
            self.assertEqual(decision["action"], "REFUSE")
            breaths_a = self._breaths(
                members[:2], purpose=EQ.destruction_purpose("iA", "L1", intent=intent_a))
            decision = EQ.evaluate_with_quorum(
                [intent_b, intent_a], [], set(), now, signer_pub, registry=registry,
                breaths=breaths_a, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                journal=self._journal(td, "intent_a.jsonl"),
            )
            self.assertEqual(decision["action"], "EXECUTE")
            breaths_tie_b = self._breaths(
                members[2:], purpose=EQ.destruction_purpose("tie-a", "L1", intent=tie_b))
            decision = EQ.evaluate_with_quorum(
                [tie_a, tie_b], [], set(), now, signer_pub, registry=registry,
                breaths=breaths_tie_b, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                journal=self._journal(td, "tie_b.jsonl"),
            )
            self.assertEqual(decision["action"], "EXECUTE")
            breaths_tie_a = self._breaths(
                members[:2], purpose=EQ.destruction_purpose("tie-b", "L1", intent=tie_a))
            decision = EQ.evaluate_with_quorum(
                [tie_a, tie_b], [], set(), now, signer_pub, registry=registry,
                breaths=breaths_tie_a, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                journal=self._journal(td, "tie_a.jsonl"),
            )
            self.assertEqual(decision["action"], "REFUSE")

    def test_concurrent_journal_consume_serializes(self):
        import threading

        members = [self._member(1), self._member(2)]
        registry = self._registry(members)
        breaths = [self._breath(m) for m in members]
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "race.jsonl"
            barrier = threading.Barrier(2)
            outcomes = []

            def worker():
                journal = EQ.BreathJournal(path, mac_key=MAC_KEY)
                barrier.wait()
                try:
                    EQ.certify_breaths(
                        breaths, registry=registry, threshold=2, suite_id=SUITE,
                        era=ERA, habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH,
                        now_epoch=NOW, journal=journal,
                    )
                    outcomes.append("ok")
                except EQ.QuorumError:
                    outcomes.append("refused")

            threads = [threading.Thread(target=worker) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
            self.assertEqual(outcomes.count("ok"), 1)
            self.assertEqual(outcomes.count("refused"), 1)
            reloaded = EQ.BreathJournal(path, mac_key=MAC_KEY)
            self.assertFalse(reloaded.stale)
            self.assertEqual(reloaded.last_counter, {"v1": 1, "v2": 1})

    def test_drift_requires_quorum_next_era_and_unique_domain_lineage(self):
        members = [self._member(1), self._member(2), self._member(3)]
        registry = self._registry(members)
        new_member = self._member(4, domain="domain-4", lineage="lineage-4")
        with tempfile.TemporaryDirectory() as td:
            journal = self._journal(td)
            out = EQ.apply_drift(
                registry=registry, op="add", verifier_id="v4", new_entry=new_member["entry"],
                threshold=2,
                breaths=self._breaths(
                    members,
                    purpose=EQ.drift_purpose(
                        "add", "v4", ERA + 1, new_entry=new_member["entry"]
                    ),
                ),
                suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT,
                chain_epoch=CHAIN_EPOCH, current_era=ERA, effective_era=ERA + 1,
                now_epoch=NOW, journal=self._journal(td, "j1.jsonl"),
            )
            self.assertIn("v4", out)
            wrong_member = self._member(9, domain="domain-9", lineage="lineage-9")
            wrong_journal = self._journal(td, "j1-wrong.jsonl")
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.apply_drift(
                    registry=registry, op="add", verifier_id="v4",
                    new_entry=wrong_member["entry"], threshold=2,
                    breaths=self._breaths(
                        members,
                        purpose=EQ.drift_purpose(
                            "add", "v4", ERA + 1, new_entry=new_member["entry"]
                        ),
                    ),
                    suite_id=SUITE, era=ERA, habitat_digest=HABITAT,
                    chain_epoch=CHAIN_EPOCH, current_era=ERA, effective_era=ERA + 1,
                    now_epoch=NOW, journal=wrong_journal,
                )
            self.assertFalse(wrong_journal.path.exists())
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.apply_drift(
                    registry=registry, op="add", verifier_id="v4",
                    new_entry=new_member["entry"], threshold=2,
                    breaths=self._breaths(
                        members,
                        purpose=EQ.drift_purpose(
                            "add", "v4", ERA, new_entry=new_member["entry"]
                        ),
                    ),
                    suite_id=SUITE, era=ERA, habitat_digest=HABITAT,
                    chain_epoch=CHAIN_EPOCH, current_era=ERA, effective_era=ERA,
                    now_epoch=NOW, journal=self._journal(td, "j2.jsonl"),
                )
            bad_journal = self._journal(td, "j3.jsonl")
            dup_domain_entry = EQ.QuorumPublicKey(
                classical=new_member["entry"].classical,
                pqc=new_member["entry"].pqc,
                domain="domain-1", lineage="lineage-new",
            )
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.apply_drift(
                    registry=registry, op="add", verifier_id="v5",
                    new_entry=dup_domain_entry,
                    threshold=2,
                    breaths=self._breaths(
                        members,
                        purpose=EQ.drift_purpose(
                            "add", "v5", ERA + 1, new_entry=dup_domain_entry
                        ),
                    ),
                    suite_id=SUITE, era=ERA, habitat_digest=HABITAT,
                    chain_epoch=CHAIN_EPOCH, current_era=ERA,
                    effective_era=ERA + 1, now_epoch=NOW, journal=bad_journal,
                )
            self.assertEqual(bad_journal.last_counter, {})
            self.assertFalse(bad_journal.path.exists())
            dup_lineage_entry = EQ.QuorumPublicKey(
                classical=new_member["entry"].classical,
                pqc=new_member["entry"].pqc,
                domain="domain-6", lineage="lineage-1",
            )
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.apply_drift(
                    registry=registry, op="add", verifier_id="v6",
                    new_entry=dup_lineage_entry,
                    threshold=2,
                    breaths=self._breaths(
                        members,
                        purpose=EQ.drift_purpose(
                            "add", "v6", ERA + 1, new_entry=dup_lineage_entry
                        ),
                    ),
                    suite_id=SUITE, era=ERA,
                    habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, current_era=ERA,
                    effective_era=ERA + 1, now_epoch=NOW, journal=self._journal(td, "j4.jsonl"),
                )
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.apply_drift(
                    registry=registry, op="add", verifier_id="v1",
                    new_entry=new_member["entry"], threshold=2,
                    breaths=self._breaths(
                        members,
                        purpose=EQ.drift_purpose(
                            "add", "v1", ERA + 1, new_entry=new_member["entry"]
                        ),
                    ),
                    suite_id=SUITE, era=ERA, habitat_digest=HABITAT,
                    chain_epoch=CHAIN_EPOCH, current_era=ERA, effective_era=ERA + 1,
                    now_epoch=NOW, journal=self._journal(td, "j6.jsonl"),
                )
            wrong_era_journal = self._journal(td, "j7.jsonl")
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.apply_drift(
                    registry=registry, op="add", verifier_id="v4",
                    new_entry=new_member["entry"], threshold=2,
                    breaths=self._breaths(
                        members,
                        purpose=EQ.drift_purpose(
                            "add", "v4", ERA + 2, new_entry=new_member["entry"]
                        ),
                    ),
                    suite_id=SUITE, era=ERA, habitat_digest=HABITAT,
                    chain_epoch=CHAIN_EPOCH, current_era=ERA + 1,
                    effective_era=ERA + 2, now_epoch=NOW,
                    journal=wrong_era_journal,
                )
            self.assertFalse(wrong_era_journal.path.exists())
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.apply_drift(
                    registry=self._registry(members[:2]), op="remove", verifier_id="v1",
                    threshold=2,
                    breaths=self._breaths(members[:2], purpose=EQ.drift_purpose("remove", "v1", ERA + 1)),
                    suite_id=SUITE, era=ERA,
                    habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, current_era=ERA,
                    effective_era=ERA + 1, now_epoch=NOW, journal=self._journal(td, "j5.jsonl"),
                )

    def test_evaluate_with_quorum_preserves_i9(self):
        signer_priv, signer_pub = SI.sandbox_keypair()
        members = [self._member(1), self._member(2)]
        registry = self._registry(members)
        created = "2026-12-18T00:00:00Z"
        now = "2026-12-18T00:00:00Z"
        signals = [
            SI.sign_signal(m["classical"], verifier_id=m["id"], observation_digest="obs",
                           ledger_id="L1")
            for m in members
        ]
        intent = SI.sign_intent(
            signer_priv, intent_id="i1", era=ERA, ledger_id="L1", signals=signals,
            created_at=created, grace_days=0,
        )
        breaths = [
            self._breath(m, purpose=EQ.destruction_purpose("i1", "L1", intent=intent))
            for m in members
        ]
        with tempfile.TemporaryDirectory() as td:
            decision = EQ.evaluate_with_quorum(
                [intent], [], set(), now, signer_pub, registry=registry,
                breaths=breaths, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                journal=self._journal(td),
            )
            self.assertEqual(decision["action"], "EXECUTE")
            self.assertEqual(sorted(decision["quorum_verifiers"]), ["v1", "v2"])

            expired = [
                self._breath(m, expiry=CHAIN_EPOCH,
                             purpose=EQ.destruction_purpose("i1", "L1", intent=intent))
                for m in members
            ]
            decision = EQ.evaluate_with_quorum(
                [intent], [], set(), now, signer_pub, registry=registry,
                breaths=expired, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH,
                now_epoch=CHAIN_EPOCH + 1,
                journal=self._journal(td),
            )
            self.assertEqual(decision["action"], "REFUSE")


    def test_journal_legacy_records_are_refused_by_default_and_need_matching_checkpoint(self):
        member = self._member(1)
        breath = self._breath(member)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "legacy-default.jsonl"
            legacy = {
                "version": EQ.VERSION,
                "breaths": [breath],
                "chain_epoch": CHAIN_EPOCH, "now_epoch": NOW,
            }
            path.write_text(json.dumps(legacy) + "\n", encoding="utf-8")
            default = EQ.BreathJournal(path, mac_key=MAC_KEY)
            self.assertTrue(default.stale)
            with self.assertRaises(EQ.QuorumStaleError):
                default.consume(
                    [self._breath(member, counter=2)],
                    chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                )
            empty_path = Path(td) / "no-legacy.jsonl"
            empty_checkpoint = EQ.make_legacy_checkpoint(
                MAC_KEY, counters={breath["verifier_id"]: 1},
                chain_epoch=None, now_epoch=None,
                legacy_records=[],
            )
            empty_journal = EQ.BreathJournal(
                empty_path, allow_legacy=True, mac_key=MAC_KEY,
                legacy_checkpoint=empty_checkpoint,
            )
            self.assertTrue(empty_journal.stale)
            with self.assertRaises(EQ.QuorumStaleError):
                empty_journal.consume(
                    [self._breath(member, counter=2)],
                    chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                )
            wrong_checkpoint = EQ.BreathJournal(
                path, allow_legacy=True, mac_key=MAC_KEY,
                legacy_checkpoint=EQ.make_legacy_checkpoint(
                    MAC_KEY, counters={breath["verifier_id"]: 99},
                    chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                ),
            )
            self.assertTrue(wrong_checkpoint.stale)
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.BreathJournal(
                    path, allow_legacy=True, mac_key=MAC_KEY
                )
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.BreathJournal(
                    path, allow_legacy=True, mac_key=MAC_KEY,
                    legacy_checkpoint={
                        "counters": {breath["verifier_id"]: 1},
                        "chain_epoch": CHAIN_EPOCH, "now_epoch": NOW,
                    },
                )
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.BreathJournal(
                    path, allow_legacy=True, mac_key=MAC_KEY,
                    legacy_checkpoint=EQ.make_legacy_checkpoint(
                        b"wrong-key-0123456789abcdef-0123456789",
                        counters={breath["verifier_id"]: 1},
                        chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                    ),
                )

    def test_journal_mac_chain_detects_tampering_and_wrong_key(self):
        member = self._member(1)
        breath = self._breath(member)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "mac.jsonl"
            journal = EQ.BreathJournal(path, mac_key=MAC_KEY)
            journal.consume([breath], chain_epoch=CHAIN_EPOCH, now_epoch=NOW)
            record = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(record["version"], EQ.JOURNAL_VERSION)
            self.assertRegex(record["mac"], r"^[0-9a-f]{64}$")
            body = {k: v for k, v in record.items() if k != "mac"}
            expected_mac = hmac.new(
                MAC_KEY,
                EQ.JOURNAL_RECORD_DOMAIN
                + json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            self.assertEqual(record["mac"], expected_mac)
            self.assertFalse(EQ.BreathJournal(path, mac_key=MAC_KEY).stale)
            tampered = dict(record)
            tampered["breaths"] = [dict(breath, counter=2)]
            path.write_text(json.dumps(tampered) + "\n", encoding="utf-8")
            reopened = EQ.BreathJournal(path, mac_key=MAC_KEY)
            self.assertTrue(reopened.stale)
            with self.assertRaises(EQ.QuorumStaleError):
                reopened.consume(
                    [self._breath(member, counter=3)],
                    chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                )
            wrong_path = Path(td) / "wrong.jsonl"
            EQ.BreathJournal(wrong_path, mac_key=MAC_KEY).consume(
                [breath], chain_epoch=CHAIN_EPOCH, now_epoch=NOW
            )
            wrong = EQ.BreathJournal(wrong_path, mac_key=b"wrong-key-0123456789abcdef-0123456789")
            self.assertTrue(wrong.stale)
            with self.assertRaises(EQ.QuorumStaleError):
                wrong.consume(
                    [self._breath(member, counter=3)],
                    chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                )

    def test_journal_mac_chain_rejects_spliced_authenticated_record(self):
        member = self._member(1)
        with tempfile.TemporaryDirectory() as td:
            first_path = Path(td) / "a.jsonl"
            second_path = Path(td) / "b.jsonl"
            EQ.BreathJournal(first_path, mac_key=MAC_KEY).consume(
                [self._breath(member, counter=1)],
                chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
            )
            EQ.BreathJournal(second_path, mac_key=MAC_KEY).consume(
                [self._breath(member, counter=2)],
                chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
            )
            second = second_path.read_text(encoding="utf-8").splitlines()[0]
            with first_path.open("a", encoding="utf-8") as handle:
                handle.write(second + "\n")
            spliced = EQ.BreathJournal(first_path, mac_key=MAC_KEY)
            self.assertTrue(spliced.stale)
            with self.assertRaises(EQ.QuorumStaleError):
                spliced.consume(
                    [self._breath(member, counter=3)],
                    chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                )

    def test_journal_legacy_record_after_authenticated_record_is_refused(self):
        member = self._member(1)
        breath = self._breath(member)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "downgrade.jsonl"
            EQ.BreathJournal(path, mac_key=MAC_KEY).consume(
                [breath], chain_epoch=CHAIN_EPOCH, now_epoch=NOW
            )
            legacy = {
                "version": EQ.VERSION,
                "breaths": [self._breath(member, counter=2)],
                "chain_epoch": CHAIN_EPOCH, "now_epoch": NOW,
            }
            with path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(legacy) + "\n")
            downgraded = EQ.BreathJournal(
                path, allow_legacy=True, mac_key=MAC_KEY,
                legacy_checkpoint=EQ.make_legacy_checkpoint(
                    MAC_KEY, counters={}, chain_epoch=None,
                    now_epoch=None,
                ),
            )
            self.assertTrue(downgraded.stale)
            with self.assertRaises(EQ.QuorumStaleError):
                downgraded.consume(
                    [self._breath(member, counter=3)],
                    chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                )

    def test_recover_torn_tail_refuses_legacy_only_prefix(self):
        member = self._member(1)
        breath = self._breath(member)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "legacy-torn.jsonl"
            legacy = {
                "version": EQ.VERSION,
                "breaths": [breath],
                "chain_epoch": CHAIN_EPOCH, "now_epoch": NOW,
            }
            path.write_bytes((json.dumps(legacy) + "\n").encode("utf-8") + b"{truncated")
            journal = EQ.BreathJournal(
                path, allow_legacy=True, mac_key=MAC_KEY,
                legacy_checkpoint=EQ.make_legacy_checkpoint(
                    MAC_KEY, counters={breath["verifier_id"]: 1},
                    chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                ),
            )
            with self.assertRaises(EQ.QuorumStaleError):
                journal.recover_torn_tail(
                    expected_counters={breath["verifier_id"]: 1},
                    expected_chain_epoch=CHAIN_EPOCH,
                    expected_now_epoch=NOW,
                )

    def test_journal_requires_mac_key_for_v2_writes(self):
        member = self._member(1)
        breath = self._breath(member)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "no-key.jsonl"
            journal = EQ.BreathJournal(path)
            with self.assertRaises(EQ.QuorumValidationError):
                journal.consume(
                    [breath], chain_epoch=CHAIN_EPOCH, now_epoch=NOW
                )
            self.assertTrue(journal.stale)
            self.assertFalse(path.exists())

    def test_journal_legacy_v1_record_loads_but_new_write_is_v2(self):
        member = self._member(1)
        breath = self._breath(member)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "legacy.jsonl"
            legacy = {
                "version": EQ.VERSION,
                "breaths": [breath],
                "chain_epoch": CHAIN_EPOCH,
                "now_epoch": NOW,
            }
            path.write_text(json.dumps(legacy) + "\n", encoding="utf-8")
            checkpoint = EQ.make_legacy_checkpoint(
                MAC_KEY, counters={breath["verifier_id"]: 1},
                chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                legacy_records=[legacy],
            )
            journal = EQ.BreathJournal(
                path, allow_legacy=True, mac_key=MAC_KEY,
                legacy_checkpoint=checkpoint,
            )
            self.assertFalse(journal.stale)
            journal.consume(
                [self._breath(member, counter=2)],
                chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
            )
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(json.loads(lines[1])["version"], EQ.JOURNAL_VERSION)
            expected_anchor = hmac.new(
                MAC_KEY,
                EQ.LEGACY_PREFIX_DOMAIN
                + json.dumps(legacy, sort_keys=True, separators=(",", ":")).encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            self.assertEqual(json.loads(lines[1])["prev_mac"], expected_anchor)
            self.assertNotEqual(json.loads(lines[1])["prev_mac"], EQ.GENESIS_MAC)
            self.assertFalse(EQ.BreathJournal(
                path, allow_legacy=True, mac_key=MAC_KEY,
                legacy_checkpoint=checkpoint,
            ).stale)
            default_reopen = EQ.BreathJournal(path, mac_key=MAC_KEY)
            self.assertTrue(default_reopen.stale)
            with self.assertRaises(EQ.QuorumStaleError):
                default_reopen.consume(
                    [self._breath(member, counter=3)],
                    chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                )
            # Tampering with the legacy prefix after the first v2 record must
            # break the anchor and mark the reopened journal stale.
            tampered = dict(legacy)
            tampered["breaths"] = [dict(breath, counter=1, expiry=CHAIN_EPOCH + 1)]
            path.write_text(
                json.dumps(tampered) + "\n" + lines[1] + "\n", encoding="utf-8"
            )
            with self.assertRaises(EQ.QuorumStaleError):
                EQ.BreathJournal(
                    path, allow_legacy=True, mac_key=MAC_KEY,
                    legacy_checkpoint=EQ.make_legacy_checkpoint(
                        MAC_KEY, counters={breath["verifier_id"]: 1},
                        chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                        legacy_records=[legacy],
                    ),
                ).consume(
                    [self._breath(member, counter=3)],
                    chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                )
            # A legacy prefix record with an empty breath list is refused.
            empty_path = Path(td) / "legacy-empty.jsonl"
            empty_legacy = {
                "version": EQ.VERSION, "breaths": [],
                "chain_epoch": CHAIN_EPOCH, "now_epoch": NOW,
            }
            empty_path.write_text(json.dumps(empty_legacy) + "\n", encoding="utf-8")
            with self.assertRaises(EQ.QuorumStaleError):
                EQ.BreathJournal(
                    empty_path, allow_legacy=True, mac_key=MAC_KEY,
                    legacy_checkpoint=EQ.make_legacy_checkpoint(
                        MAC_KEY, counters={}, chain_epoch=CHAIN_EPOCH,
                        now_epoch=NOW, legacy_records=[empty_legacy],
                    ),
                ).consume(
                    [self._breath(member, counter=1)],
                    chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                )

    def test_journal_atomic_snapshot_keeps_previous_record_on_fsync_failure(self):
        members = [self._member(1), self._member(2)]
        registry = self._registry(members)
        first = [self._breath(m) for m in members]
        second = [self._breath(m, counter=2) for m in members]
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "atomic.jsonl"
            journal = EQ.BreathJournal(path, mac_key=MAC_KEY)
            EQ.certify_breaths(
                first, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                journal=journal,
            )
            before = path.read_bytes()
            journal._fsync = lambda fd: (_ for _ in ()).throw(OSError("fsync failed"))
            with self.assertRaises(EQ.QuorumStaleError):
                EQ.certify_breaths(
                    second, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                    habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                    journal=journal,
                )
            self.assertTrue(journal.stale)
            self.assertEqual(path.read_bytes(), before)
            fresh = EQ.BreathJournal(path, mac_key=MAC_KEY)
            self.assertFalse(fresh.stale)
            self.assertEqual(fresh.last_counter, {"v1": 1, "v2": 1})
            EQ.certify_breaths(
                second, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                journal=fresh,
            )
            self.assertEqual(fresh.last_counter, {"v1": 2, "v2": 2})

    def test_journal_recover_torn_tail_preserves_counters(self):
        members = [self._member(1), self._member(2)]
        registry = self._registry(members)
        first = [self._breath(m) for m in members]
        second = [self._breath(m, counter=2) for m in members]
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "recover.jsonl"
            journal = EQ.BreathJournal(path, mac_key=MAC_KEY)
            EQ.certify_breaths(
                first, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                journal=journal,
            )
            good = path.read_bytes()
            partial = b'{"version":1,"breaths":['
            path.write_bytes(good + partial)
            stale = EQ.BreathJournal(path, mac_key=MAC_KEY)
            self.assertTrue(stale.stale)
            with self.assertRaises(EQ.QuorumStaleError):
                EQ.certify_breaths(
                    second, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                    habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                    journal=stale,
                )
            with self.assertRaises(EQ.QuorumStaleError):
                stale.recover_torn_tail()
            self.assertEqual(path.read_bytes(), good + partial)
            with self.assertRaises(EQ.QuorumStaleError):
                stale.recover_torn_tail(
                    expected_counters={"v1": 2, "v2": 2},
                    expected_chain_epoch=CHAIN_EPOCH, expected_now_epoch=NOW,
                )
            self.assertEqual(path.read_bytes(), good + partial)
            with self.assertRaises(EQ.QuorumStaleError):
                stale.recover_torn_tail(
                    expected_counters={"v1": 1, "v2": 1},
                    expected_chain_epoch=CHAIN_EPOCH, expected_now_epoch=NOW + 1,
                )
            info = stale.recover_torn_tail(
                expected_counters={"v1": 1, "v2": 1},
                expected_chain_epoch=CHAIN_EPOCH, expected_now_epoch=NOW,
            )
            self.assertTrue(info["recovered"])
            self.assertEqual(info["truncated_bytes"], len(partial))
            self.assertFalse(info["appended_newline"])
            self.assertEqual(path.read_bytes(), good)
            self.assertFalse(stale.stale)
            self.assertEqual(stale.last_counter, {"v1": 1, "v2": 1})
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.certify_breaths(
                    first, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                    habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                    journal=stale,
                )
            EQ.certify_breaths(
                second, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                journal=stale,
            )
            # A complete record that lost only its newline is not promoted without
            # explicit operator acceptance.
            good_no_newline = path.read_bytes().rstrip(b"\n")
            path.write_bytes(good_no_newline)
            resumed = EQ.BreathJournal(path, mac_key=MAC_KEY)
            with self.assertRaises(EQ.QuorumStaleError):
                resumed.recover_torn_tail()
            self.assertEqual(path.read_bytes(), good_no_newline)
            info = resumed.recover_torn_tail(
                accept_complete_tail=True, expected_counters={"v1": 2, "v2": 2},
                expected_chain_epoch=CHAIN_EPOCH, expected_now_epoch=NOW,
            )
            self.assertTrue(info["appended_newline"])
            self.assertTrue(path.read_bytes().endswith(b"\n"))
            self.assertEqual(resumed.last_counter, {"v1": 2, "v2": 2})
            # Without matching external checkpoint counters, explicit acceptance refuses.
            path.write_bytes(good_no_newline)
            again = EQ.BreathJournal(path, mac_key=MAC_KEY)
            with self.assertRaises(EQ.QuorumStaleError):
                again.recover_torn_tail(accept_complete_tail=True)
            with self.assertRaises(EQ.QuorumStaleError):
                again.recover_torn_tail(
                    accept_complete_tail=True,
                    expected_counters={"v1": 1, "v2": 1},
                    expected_chain_epoch=CHAIN_EPOCH, expected_now_epoch=NOW,
                )
            self.assertEqual(path.read_bytes(), good_no_newline)
            path.unlink()
            missing = EQ.BreathJournal(path, mac_key=MAC_KEY)
            with self.assertRaises(EQ.QuorumStaleError):
                missing.recover_torn_tail(
                    expected_counters={}, expected_chain_epoch=None,
                    expected_now_epoch=None,
                )

    def test_journal_recover_refuses_malformed_complete_line(self):
        members = [self._member(1), self._member(2)]
        registry = self._registry(members)
        breaths = [self._breath(m) for m in members]
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "badline.jsonl"
            EQ.certify_breaths(
                breaths, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                journal=EQ.BreathJournal(path, mac_key=MAC_KEY),
            )
            bad = path.read_bytes() + b"{bad}\n"
            path.write_bytes(bad)
            journal = EQ.BreathJournal(path, mac_key=MAC_KEY)
            self.assertTrue(journal.stale)
            with self.assertRaises(EQ.QuorumStaleError):
                journal.recover_torn_tail(
                    expected_counters={"v1": 1, "v2": 1},
                    expected_chain_epoch=CHAIN_EPOCH, expected_now_epoch=NOW,
                )
            self.assertEqual(path.read_bytes(), bad)
            # A JSON-valid but schema-invalid unterminated tail is a malformed
            # complete-looking record: refused and untouched, not truncated.
            malformed_tail = path.read_bytes() + b'{"version":1,"breaths":[],"chain_epoch":20}'
            path.write_bytes(malformed_tail)
            tail_journal = EQ.BreathJournal(path, mac_key=MAC_KEY)
            self.assertTrue(tail_journal.stale)
            with self.assertRaises(EQ.QuorumStaleError):
                tail_journal.recover_torn_tail(
                    expected_counters={"v1": 1, "v2": 1},
                    expected_chain_epoch=CHAIN_EPOCH, expected_now_epoch=NOW,
                )
            self.assertEqual(path.read_bytes(), malformed_tail)

    def test_journal_epoch_metadata_blocks_stale_clock_replay(self):
        members = [self._member(1), self._member(2)]
        registry = self._registry(members)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "epochs.jsonl"
            journal = EQ.BreathJournal(path, mac_key=MAC_KEY)
            first = [self._breath(m, chain_epoch=20, expiry=22) for m in members]
            EQ.certify_breaths(
                first, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=20, now_epoch=21, journal=journal,
            )
            record = json.loads(path.read_text(encoding="utf-8").strip())
            self.assertEqual(record["chain_epoch"], 20)
            self.assertEqual(record["now_epoch"], 21)
            fresh = EQ.BreathJournal(path, mac_key=MAC_KEY)
            self.assertEqual(fresh.last_chain_epoch, 20)
            self.assertEqual(fresh.last_now_epoch, 21)
            stale_breaths = [self._breath(m, chain_epoch=19, expiry=25, counter=2) for m in members]
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.certify_breaths(
                    stale_breaths, registry=registry, threshold=2, suite_id=SUITE,
                    era=ERA, habitat_digest=HABITAT, chain_epoch=19, now_epoch=22,
                    journal=fresh,
                )
            lowered_now = [self._breath(m, chain_epoch=20, expiry=22, counter=2) for m in members]
            with self.assertRaises(EQ.QuorumValidationError):
                EQ.certify_breaths(
                    lowered_now, registry=registry, threshold=2, suite_id=SUITE,
                    era=ERA, habitat_digest=HABITAT, chain_epoch=20, now_epoch=20,
                    journal=fresh,
                )
            self.assertEqual(fresh.last_counter, {"v1": 1, "v2": 1})
            next_epoch = [self._breath(m, chain_epoch=22, expiry=24, counter=3) for m in members]
            EQ.certify_breaths(
                next_epoch, registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=22, now_epoch=22, journal=fresh,
            )

    def test_evaluate_with_quorum_bounds_intent_batch(self):
        signer_priv, signer_pub = SI.sandbox_keypair()
        members = [self._member(i) for i in (1, 2)]
        registry = self._registry(members)
        signals = [
            SI.sign_signal(m["classical"], verifier_id=m["id"],
                           observation_digest="obs", ledger_id="L1")
            for m in members
        ]
        intent = SI.sign_intent(
            signer_priv, intent_id="i1", era=ERA, ledger_id="L1",
            signals=signals, created_at="2026-12-18T00:00:00Z", grace_days=0,
        )
        now = "2026-12-18T01:00:00Z"
        with tempfile.TemporaryDirectory() as td:
            decision = EQ.evaluate_with_quorum(
                [intent] * (EQ.MAX_INTENTS + 1), [], set(), now, signer_pub,
                registry=registry, breaths=[], threshold=2, suite_id=SUITE,
                era=ERA, habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH,
                now_epoch=NOW, journal=self._journal(td, "bounds-i.jsonl"),
            )
            self.assertEqual(decision["action"], "REFUSE")
            self.assertIn("too many intents presented", decision["reasons"][0])
            decision = EQ.evaluate_with_quorum(
                [intent], [{}] * (EQ.MAX_CANCELLATIONS + 1), set(), now,
                signer_pub, registry=registry, breaths=[], threshold=2,
                suite_id=SUITE, era=ERA, habitat_digest=HABITAT,
                chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                journal=self._journal(td, "bounds-c.jsonl"),
            )
            self.assertEqual(decision["action"], "REFUSE")
            self.assertIn("too many cancellations presented", decision["reasons"][0])

    def test_evaluate_with_quorum_refuses_winner_mirror_mismatch(self):
        signer_priv, signer_pub = SI.sandbox_keypair()
        members = [self._member(i) for i in (1, 2, 3, 4)]
        registry = self._registry(members)
        signals_a = [
            SI.sign_signal(m["classical"], verifier_id=m["id"], observation_digest="obsA",
                           ledger_id="L1")
            for m in members[:2]
        ]
        signals_b = [
            SI.sign_signal(m["classical"], verifier_id=m["id"], observation_digest="obsB",
                           ledger_id="L1")
            for m in members[2:]
        ]
        intent_a = SI.sign_intent(
            signer_priv, intent_id="iA", era=ERA, ledger_id="L1", signals=signals_a,
            created_at="2026-12-18T00:00:00Z", grace_days=0,
        )
        intent_b = SI.sign_intent(
            signer_priv, intent_id="iB", era=ERA, ledger_id="L1", signals=signals_b,
            created_at="2026-12-18T00:10:00Z", grace_days=0,
        )
        now = "2026-12-18T01:00:00Z"
        original = SI.evaluate

        def mismatched(intents, *args, **kwargs):
            decision = original(intents, *args, **kwargs)
            if len(intents) > 1:
                decision = dict(decision)
                reasons = [
                    r for r in decision.get("reasons", [])
                    if not str(r).startswith("iB: refused")
                ]
                reasons.append(
                    "iA: refused — activation cap: at most 1 era(s) per activation"
                )
                decision["reasons"] = reasons
            return decision

        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(SI, "evaluate", side_effect=mismatched):
                decision = EQ.evaluate_with_quorum(
                    [intent_a, intent_b], [], set(), now, signer_pub, registry=registry,
                    breaths=[], threshold=2, suite_id=SUITE, era=ERA,
                    habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                    journal=self._journal(td, "mismatch.jsonl"),
                )
            self.assertEqual(decision["action"], "REFUSE")
            self.assertIn("I9 winner selection mismatch", decision["reasons"][0])

    def test_key_schemes_enforced_exact_roles(self):
        m1 = self._member(1)
        m2 = self._member(2)
        other_ed = SB.new_key().public_key()
        bad_pqc = {"v1": EQ.QuorumPublicKey(
            classical=m1["entry"].classical, pqc=other_ed,
            domain="d1", lineage="l1")}
        with self.assertRaises(EQ.QuorumValidationError):
            EQ.validate_registry(bad_pqc)
        bad_classical = {"v1": EQ.QuorumPublicKey(
            classical=m2["entry"].pqc, pqc=m1["entry"].pqc,
            domain="d1", lineage="l1")}
        with self.assertRaises(EQ.QuorumValidationError):
            EQ.validate_registry(bad_classical)
        with self.assertRaises(EQ.QuorumValidationError):
            EQ.sign_breath(
                m1["classical"], m1["classical"], verifier_id="v1", domain="d1",
                lineage="l1", suite_id=SUITE, era=ERA, habitat_digest=HABITAT,
                chain_epoch=CHAIN_EPOCH, expiry=CHAIN_EPOCH + 2, counter=1,
            )
        with self.assertRaises(EQ.QuorumValidationError):
            EQ.sign_breath(
                m1["pqc"], m1["pqc"], verifier_id="v1", domain="d1",
                lineage="l1", suite_id=SUITE, era=ERA, habitat_digest=HABITAT,
                chain_epoch=CHAIN_EPOCH, expiry=CHAIN_EPOCH + 2, counter=1,
            )

    def test_preflight_rejects_before_signature_verification(self):
        members = [self._member(1), self._member(2), self._member(3)]
        registry = self._registry(members)
        breaths = [self._breath(m) for m in members]
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(
                EQ, "verify_breath", side_effect=AssertionError("signature verification called")
            ):
                with self.assertRaisesRegex(
                    EQ.QuorumValidationError, "duplicate verifier in quorum"
                ):
                    EQ.certify_breaths(
                        [breaths[0], breaths[0]], registry=registry, threshold=2,
                        suite_id=SUITE, era=ERA, habitat_digest=HABITAT,
                        chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                        journal=self._journal(td, "dup.jsonl"),
                    )
                with self.assertRaisesRegex(
                    EQ.QuorumValidationError, "quorum threshold not met"
                ):
                    EQ.certify_breaths(
                        [breaths[0]], registry=registry, threshold=2,
                        suite_id=SUITE, era=ERA, habitat_digest=HABITAT,
                        chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                        journal=self._journal(td, "short.jsonl"),
                    )
                with self.assertRaisesRegex(
                    EQ.QuorumValidationError, "too many breaths presented"
                ):
                    EQ.certify_breaths(
                        [breaths[0]] * (EQ.MAX_QUORUM_BREATHS + 1),
                        registry=registry, threshold=2, suite_id=SUITE, era=ERA,
                        habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                        journal=self._journal(td, "large.jsonl"),
                    )
                huge = self._breath(members[0], purpose="p" * EQ.MAX_BREATH_BYTES)
                with self.assertRaisesRegex(
                    EQ.QuorumValidationError, "breath exceeds maximum encoded size"
                ):
                    EQ.certify_breaths(
                        [huge, breaths[1]], registry=registry, threshold=2,
                        suite_id=SUITE, era=ERA, habitat_digest=HABITAT,
                        chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                        journal=self._journal(td, "huge.jsonl"),
                    )
            with self.assertRaisesRegex(
                EQ.QuorumValidationError, "breath exceeds maximum encoded size"
            ):
                EQ.verify_breath(
                    huge, registry=registry, suite_id=SUITE, era=ERA,
                    habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
                )


if __name__ == "__main__":
    unittest.main()
