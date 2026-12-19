# SPDX-License-Identifier: Apache-2.0
"""Tests for action-class quorum policy and two-phase pending certificates."""

from __future__ import annotations

import inspect
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import era_action_policy as AP
import era_pending_intent as PI
import era_quorum as EQ
import sign_binding as SB
import destroy_order as DO

SUITE = "bubble-test-v1"
HABITAT = bytes(range(32))
ERA = 7
CHAIN_EPOCH = 21
NOW = 21
MAC_KEY = b"pending-test-mac-key-0123456789abcdef"

DESTRUCTION_LITERAL = "phq-destroy-v1|a7a9b359f51d85b9bce5b956b95964b12d255a3ebfecabcee06ab4b4048b8735"
DRIFT_LITERAL = "phq-drift-v1|d3f561044c210c54a34d1a56848d767003c7f1a766aa0428bf3d49bc2d0b4aab"


class ActionPolicyTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        base = Path(self.td.name)
        self.journal = PI.PendingJournal(
            base / "pending.jsonl", mac_key=MAC_KEY,
            anchor_path=base / "pending.anchor.json",
        )
        self.breath_journal = EQ.BreathJournal(
            base / "breaths.jsonl", mac_key=MAC_KEY,
        )
        self.members = [self._member(i) for i in (1, 2)]
        self.registry = {m["id"]: m["entry"] for m in self.members}

    def _member(self, i):
        classical = SB.new_key()
        pqc = SB.new_pqc_key()
        entry = EQ.QuorumPublicKey(
            classical=classical.public_key(), pqc=pqc.public_key(),
            domain=f"domain-{i}", lineage=f"lineage-{i}",
        )
        return {
            "id": f"v{i}", "classical": classical, "pqc": pqc, "entry": entry,
            "domain": entry.domain, "lineage": entry.lineage,
        }

    def _breath(self, member, *, purpose, chain_epoch=CHAIN_EPOCH, now=None,
                counter=1, era=ERA):
        expiry = chain_epoch + 2
        return EQ.sign_breath(
            member["classical"], member["pqc"],
            verifier_id=member["id"], domain=member["domain"],
            lineage=member["lineage"], suite_id=SUITE, era=era,
            habitat_digest=HABITAT, chain_epoch=chain_epoch,
            expiry=expiry, counter=counter, purpose=purpose,
        )

    def _issue(self, action_class="drift", digest="ab" * 32, now=20, threshold=2, **kwargs):
        return AP.issue_pending(
            self.journal, action_class=action_class, action_digest=digest,
            threshold=threshold, now_epoch=now, **kwargs,
        )

    def _finalize(self, cert, *, now=21, chain_epoch=21, breaths=None, counter=1):
        purpose = AP.action_purpose(cert.cert_id, cert.action_digest)
        if breaths is None:
            breaths = [self._breath(m, purpose=purpose, chain_epoch=chain_epoch,
                                    counter=counter) for m in self.members]
        return AP.finalize_pending(
            self.journal, cert.cert_id, breaths=breaths, registry=self.registry,
            suite_id=SUITE, era=ERA, habitat_digest=HABITAT,
            chain_epoch=chain_epoch, now_epoch=now,
            breath_journal=self.breath_journal,
        )

    def test_policy_classes_exclude_destruction_and_issuance_and_legacy_purposes_unchanged(self):
        self.assertNotIn("destruction", AP.DEFAULT_POLICIES)
        self.assertNotIn("issuance", AP.DEFAULT_POLICIES)
        for forbidden in ("destruction", "issuance"):
            with self.assertRaises(PI.PendingError):
                AP.policy_for(forbidden)
            with self.assertRaises(PI.PendingError):
                self._issue(forbidden)
        self.assertEqual(
            EQ.destruction_purpose(
                "intent-1", "ledger-1",
                intent={"intent_id": "intent-1", "ledger_id": "ledger-1", "signals": []},
            ),
            DESTRUCTION_LITERAL,
        )
        self.assertEqual(EQ.drift_purpose("remove", "v1", 7), DRIFT_LITERAL)
        source = inspect.getsource(DO)
        self.assertNotIn("era_action_policy", source)
        self.assertNotIn("era_pending_intent", source)

    def test_action_purpose_strict_parse(self):
        cert = self._issue(digest="cd" * 32)
        purpose = AP.action_purpose(cert.cert_id, cert.action_digest)
        self.assertEqual(AP.parse_action_purpose(purpose), (cert.cert_id, "cd" * 32))
        for bad in (
            purpose.replace("phq-action-v1|", "phq-action-v2|"),
            purpose.replace(f":{cert.cert_id}", f":x{cert.cert_id}"),
            purpose.replace("cd" * 32, "CD" * 32),
            "x" + purpose,
            purpose + "|extra",
            EQ.destruction_purpose(
                "intent-1", "ledger-1",
                intent={"intent_id": "intent-1", "ledger_id": "ledger-1", "signals": []},
            ),
            EQ.drift_purpose("remove", "v1", 7),
            "quorum",
        ):
            with self.assertRaises(PI.PendingError, msg=bad):
                AP.parse_action_purpose(bad)
        long_cert = "a" * 129
        long_purpose = f"phq-action-v1|{len(long_cert)}:{long_cert}|64:{'cd' * 32}"
        with self.assertRaises(PI.PendingError):
            AP.parse_action_purpose(long_purpose)
        with self.assertRaises(PI.PendingError):
            AP.action_purpose("a|b", "cd" * 32)

    def test_issue_validation_and_vetoable_flags(self):
        with self.assertRaises(PI.PendingError):
            self._issue(threshold=1)
        with self.assertRaises(PI.PendingError):
            self._issue(threshold=256)
        with self.assertRaises(PI.PendingError):
            self._issue(veto_window=2, ttl_epochs=2)
        with self.assertRaises(PI.PendingError):
            self._issue(veto_window=0)
        with self.assertRaises(PI.PendingError):
            self._issue(ttl_epochs=3)
        with self.assertRaises(PI.PendingError):
            self._issue(veto_window=1, ttl_epochs=1)
        with self.assertRaises(PI.PendingError):
            self._issue(action_class="revocation_rotation", veto_window=1)
        cert = self._issue(action_class="revocation_rotation", now=20, ttl_epochs=4)
        self.assertFalse(cert.vetoable)
        self.assertEqual(cert.veto_window, 0)
        other = self._issue(action_class="revocation_rotation", now=20, ttl_epochs=4)
        self.assertNotEqual(cert.nonce, other.nonce)
        self.assertNotEqual(cert.cert_id, other.cert_id)
        with self.assertRaisesRegex(PI.PendingError, "not permitted"):
            AP.record_veto(self.journal, cert_id=cert.cert_id, voter_id="v1", now_epoch=20)

    def test_finalize_requires_window_then_fresh_quorum(self):
        cert = self._issue(now=20)
        with self.assertRaises(PI.PendingError):
            self._finalize(cert, now=20, chain_epoch=20, breaths=[])
        with self.assertRaises(EQ.QuorumValidationError):
            self._finalize(self._issue(now=20), now=21, breaths=[])
        accepted = self._finalize(cert, now=21, chain_epoch=21)
        self.assertEqual([b["verifier_id"] for b in accepted], ["v1", "v2"])
        self.assertEqual(self.journal.state()["finalized"][cert.cert_id]["epoch"], 21)
        with self.assertRaises(PI.PendingError):
            self._finalize(cert, now=21, chain_epoch=21, counter=2)

    def test_record_veto_treats_journal_duplicate_as_idempotent(self):
        cert = self._issue(action_class="drift", digest="ab" * 32, now=20)
        stale = self.journal.state()
        stale["vetoes"] = {}
        with mock.patch.object(self.journal, "state", return_value=stale):
            with mock.patch.object(
                self.journal, "append",
                side_effect=PI.PendingJournalError("duplicate veto by voter"),
            ):
                self.assertFalse(AP.record_veto(
                    self.journal, cert_id=cert.cert_id, voter_id="owner", now_epoch=20,
                ))

    def test_concurrent_duplicate_veto_returns_false_without_raising(self):
        cert = self._issue(action_class="drift", digest="ab" * 32, now=20)
        barrier = threading.Barrier(2)
        results = []
        errors = []

        def voter():
            barrier.wait()
            try:
                results.append(AP.record_veto(
                    self.journal, cert_id=cert.cert_id, voter_id="owner", now_epoch=20,
                ))
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=voter) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(sorted(results), [False, True])
        self.assertEqual(self.journal.state()["vetoes"][cert.cert_id], {"owner"})

    def test_veto_is_idempotent_and_blocks_finalize(self):
        cert = self._issue(now=20)
        self.assertTrue(AP.record_veto(
            self.journal, cert_id=cert.cert_id, voter_id="v1", now_epoch=20,
        ))
        count = len(self.journal.records())
        self.assertFalse(AP.record_veto(
            self.journal, cert_id=cert.cert_id, voter_id="v1", now_epoch=20,
        ))
        self.assertEqual(len(self.journal.records()), count)
        with self.assertRaises(PI.PendingError):
            self._finalize(cert, now=21, chain_epoch=21)
        with self.assertRaisesRegex(PI.PendingError, "veto window has elapsed"):
            AP.record_veto(self.journal, cert_id=cert.cert_id, voter_id="owner", now_epoch=21)
        owner_cert = self._issue(now=20)
        self.assertTrue(AP.record_veto(
            self.journal, cert_id=owner_cert.cert_id, voter_id="owner", now_epoch=20,
        ))
        with self.assertRaises(PI.PendingError):
            self._finalize(owner_cert, now=21, chain_epoch=21)

    def test_expiry_and_early_finalize_refused(self):
        cert = self._issue(now=20, ttl_epochs=2, veto_window=1)
        purpose = AP.action_purpose(cert.cert_id, cert.action_digest)
        early = [self._breath(m, purpose=purpose, chain_epoch=20) for m in self.members]
        with mock.patch.object(AP.EQ, "certify_breaths") as certify:
            with self.assertRaises(PI.PendingError):
                self._finalize(cert, now=20, chain_epoch=20, breaths=early)
            certify.assert_not_called()
        expired = [self._breath(m, purpose=purpose, chain_epoch=22) for m in self.members]
        with mock.patch.object(AP.EQ, "certify_breaths") as certify:
            with self.assertRaises(PI.PendingError):
                self._finalize(cert, now=22, chain_epoch=22, breaths=expired)
            certify.assert_not_called()
        with self.assertRaisesRegex(PI.PendingError, "veto window has elapsed"):
            AP.record_veto(self.journal, cert_id=cert.cert_id, voter_id="v1", now_epoch=22)
        with self.assertRaises(PI.PendingError):
            AP.record_veto(self.journal, cert_id=cert.cert_id, voter_id="v1", now_epoch=19)

    def test_cross_class_and_legacy_purpose_replay_refused(self):
        cert_a = self._issue(action_class="drift", digest="ab" * 32, now=20)
        cert_b = self._issue(action_class="routine_rotation", digest="cd" * 32, now=20)
        purpose_a = AP.action_purpose(cert_a.cert_id, cert_a.action_digest)
        breaths_a = [self._breath(m, purpose=purpose_a, chain_epoch=21) for m in self.members]
        with self.assertRaises(EQ.QuorumValidationError):
            self._finalize(cert_b, now=21, breaths=breaths_a)
        legacy = [self._breath(m, purpose="quorum", chain_epoch=21) for m in self.members]
        with self.assertRaises(EQ.QuorumValidationError):
            self._finalize(cert_b, now=21, breaths=legacy)
        self.assertNotIn(cert_b.cert_id, self.journal.state()["finalized"])

    def test_non_vetoable_revocation_finalizes_without_veto(self):
        cert = self._issue(action_class="revocation_rotation", now=20, ttl_epochs=4)
        accepted = self._finalize(cert, now=21, chain_epoch=21)
        self.assertEqual(len(accepted), 2)
        self.assertIn(cert.cert_id, self.journal.state()["finalized"])

    def test_rate_count_persists(self):
        AP.record_rate(self.journal, bucket="reconstruct", epoch=20)
        AP.record_rate(self.journal, bucket="reconstruct", epoch=21)
        self.assertEqual(AP.rate_count(self.journal, "reconstruct"), 2)


if __name__ == "__main__":
    unittest.main()
