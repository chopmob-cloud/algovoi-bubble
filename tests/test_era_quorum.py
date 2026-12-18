# SPDX-License-Identifier: Apache-2.0
"""Tests for the Perishable Habitat Quorum overlay (v0.9.0)."""

from __future__ import annotations

import base64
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
        return EQ.BreathJournal(Path(td) / name)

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
        extra["padding"] = "A" * 10000
        with self.assertRaises(EQ.QuorumValidationError):
            EQ.verify_breath(
                extra, registry=registry, suite_id=SUITE, era=ERA,
                habitat_digest=HABITAT, chain_epoch=CHAIN_EPOCH, now_epoch=NOW,
            )
        with tempfile.TemporaryDirectory() as td:
            journal = EQ.BreathJournal(Path(td) / "extra.jsonl")
            with self.assertRaises(EQ.QuorumValidationError):
                journal.consume([extra])
            self.assertFalse(journal.path.exists())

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
                    journal=EQ.BreathJournal(torn),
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
            j1 = EQ.BreathJournal(path)
            j2 = EQ.BreathJournal(path)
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

    @unittest.skipIf(os.name == "nt", "POSIX flock concurrency regression")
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
                journal = EQ.BreathJournal(path)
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


if __name__ == "__main__":
    unittest.main()
