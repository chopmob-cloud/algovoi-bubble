# SPDX-License-Identifier: Apache-2.0
"""test_observation_digest_binding.py — F-2 pin (security review 2026-12-08).

A shred signal must COMMIT to an observation. Before F-2 the empty default
of sign_signal() passed _signal_ok(), so a signal committing to nothing
still counted toward quorum — an attestation of "I saw nothing specific"
carried the same weight as a real observation. Owner ruling 2026-12-08:
require a non-empty, well-formed digest.

Can-fail pair (Rule 5): empty/whitespace/None digests REFUSE with the
documented "malformed signal(s)" reason; a real digest EXECUTEs. If the
gate regresses to accepting "", test_empty... fails; if it over-tightens
and refuses real digests, test_real... fails.
"""
import unittest

import shred_intent as SI

OBS = "sha256:" + "ab" * 32


def _quorum(obs1, obs2):
    """Two distinct verifier keys, two signals; only the digests vary."""
    signer_priv, signer_pub = SI.sandbox_keypair(b"od-operator")
    p1, pub1 = SI.sandbox_keypair(b"od-verifier-1")
    p2, pub2 = SI.sandbox_keypair(b"od-verifier-2")
    s1 = SI.sign_signal(p1, verifier_id="v1", ledger_id="ledger-od",
                        observation_digest=obs1)
    s2 = SI.sign_signal(p2, verifier_id="v2", ledger_id="ledger-od",
                        observation_digest=obs2)
    intent = SI.sign_intent(signer_priv, intent_id="od-i1", era=3,
                            ledger_id="ledger-od", signals=[s1, s2],
                            created_at="2025-01-01T00:00:00Z")
    return SI.evaluate([intent], [], set(), "2026-12-05T00:00:00Z",
                       signer_pub, verifier_registry={"v1": pub1, "v2": pub2})


class TestObservationDigestBinding(unittest.TestCase):
    """F-2: a signal that commits to no observation is not a quorum voice."""

    def test_empty_observation_digest_is_not_a_quorum(self):
        # Can-fail control: pre-F-2 this returned EXECUTE.
        out = _quorum("", "")
        self.assertEqual(out["action"], "REFUSE", str(out["reasons"]))
        self.assertTrue(any("malformed signal" in r for r in out["reasons"]),
                        str(out["reasons"]))

    def test_whitespace_observation_digest_is_not_a_quorum(self):
        out = _quorum("   ", "\t")
        self.assertEqual(out["action"], "REFUSE", str(out["reasons"]))
        self.assertTrue(any("malformed signal" in r for r in out["reasons"]),
                        str(out["reasons"]))

    def test_missing_observation_digest_is_not_a_quorum(self):
        out = _quorum(None, None)
        self.assertEqual(out["action"], "REFUSE", str(out["reasons"]))

    def test_real_observation_digest_is_a_quorum(self):
        # Positive control (Rule 5): the gate must not refuse real digests.
        out = _quorum(OBS, OBS)
        self.assertEqual(out["action"], "EXECUTE", str(out["reasons"]))
        self.assertEqual(out["era"], 3)

    def test_divergent_observations_same_ledger_still_form_quorum(self):
        # Pin the actual semantics (conformance vectors v3 carry this shape):
        # observations are per-verifier commitments and MAY differ; the quorum
        # requires agreement on the LEDGER, not on the digest. Do not turn
        # this into a digest-equality check without regenerating the corpus.
        out = _quorum(OBS, "sha256:" + "cd" * 32)
        self.assertEqual(out["action"], "EXECUTE", str(out["reasons"]))
        self.assertEqual(out["era"], 3)


if __name__ == "__main__":
    unittest.main()