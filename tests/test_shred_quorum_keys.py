# SPDX-License-Identifier: Apache-2.0
"""Pinning test for the F-1 quorum-independence fix (security review
2026-12-08, finding F-1 in SECURITY-FINDINGS-2026-12-08.md).

The shred quorum must count DISTINCT verifier KEYS, not distinct verifier
ids/labels.  A registry that maps two verifier ids to ONE public key must
NOT form a quorum, while two genuinely distinct keys must.

The distinct-key EXECUTE case is the can-fail control: if the fix were
reverted to id-counting, the same-key case would EXECUTE and the test
would fail; if the fix over-tightened and refused legitimate distinct
keys, the control would fail.  A test that cannot fail is not a proof.
"""
import unittest

import shred_intent as SI


class TestQuorumCountsDistinctKeys(unittest.TestCase):
    CREATED = "2025-01-01T00:00:00Z"
    NOW = "2026-12-05T00:00:00Z"  # far past any grace window

    def setUp(self):
        self.operator, self.opub = SI.sandbox_keypair(b"f1-operator")
        # ONE verifier key registered under TWO ids -- the F-1 attack shape.
        shared, shared_pub = SI.sandbox_keypair(b"f1-shared-key")
        self.shared_registry = {"v1": shared_pub, "v2": shared_pub}
        self.shared_signals = [
            SI.sign_signal(shared, verifier_id="v1", ledger_id="ledger-f1",
                           observation_digest="sha256:" + "ab" * 32),
            SI.sign_signal(shared, verifier_id="v2", ledger_id="ledger-f1",
                           observation_digest="sha256:" + "ab" * 32),
        ]

    def _intent(self, signals, intent_id="f1-intent"):
        return SI.sign_intent(self.operator, intent_id=intent_id, era=3,
                              ledger_id="ledger-f1", signals=signals,
                              created_at=self.CREATED)

    def test_same_key_two_ids_is_not_a_quorum(self):
        res = SI.evaluate([self._intent(self.shared_signals)], [], set(),
                          self.NOW, self.opub,
                          verifier_registry=self.shared_registry)
        self.assertEqual(res["action"], "REFUSE")
        self.assertTrue(
            any("no quorum" in r for r in res["reasons"]),
            f"expected a no-quorum refusal, got {res['reasons']}")

    def test_distinct_keys_are_a_quorum(self):
        # Can-fail control: two genuinely distinct keys MUST still execute.
        p1, pub1 = SI.sandbox_keypair(b"f1-verifier-1")
        p2, pub2 = SI.sandbox_keypair(b"f1-verifier-2")
        registry = {"v1": pub1, "v2": pub2}
        signals = [
            SI.sign_signal(p1, verifier_id="v1", ledger_id="ledger-f1",
                           observation_digest="sha256:" + "ab" * 32),
            SI.sign_signal(p2, verifier_id="v2", ledger_id="ledger-f1",
                           observation_digest="sha256:" + "ab" * 32),
        ]
        res = SI.evaluate([self._intent(signals, "f1-intent2")], [], set(),
                          self.NOW, self.opub, verifier_registry=registry)
        self.assertEqual(res["action"], "EXECUTE",
                         f"distinct-key quorum should EXECUTE, got {res}")


if __name__ == "__main__":
    unittest.main()