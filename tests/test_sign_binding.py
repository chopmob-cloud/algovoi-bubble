# SPDX-License-Identifier: Apache-2.0
"""test_sign_binding.py — executable checks for charter v0.2 P2 sub-claims.

Sub-claim (a): AND-verification — a classical-only forgery fails while the
PQC half still gates.
Sub-claim (b): distinct context strings — signatures do not transfer
across eras, suites, or between the two halves.
"""

import unittest

import sign_binding as SB

SUITE = "bubble-suite-A"
ERA = 3
PAYLOAD = b"era-3 checkpoint record"


class _Keys(unittest.TestCase):
    def setUp(self):
        self.classical = SB.new_key()
        self.pqc = SB.new_key()
        self.classical_pub = self.classical.public_key()
        self.pqc_pub = self.pqc.public_key()
        self.bundle = SB.bundle_for(
            classical_key=self.classical, pqc_key=self.pqc,
            suite_id=SUITE, era=ERA, payload=PAYLOAD)


class AndVerification(_Keys):
    def test_a_fully_signed_bundle_verifies(self):
        self.assertTrue(self.bundle.verify(
            classical_public_key=self.classical_pub,
            pqc_public_key=self.pqc_pub,
            suite_id=SUITE, era=ERA, payload=PAYLOAD))

    def test_a_missing_classical_half_fails(self):
        b = SB.SignatureBundle(None, self.bundle.pqc_sig)
        self.assertFalse(b.verify(
            classical_public_key=self.classical_pub,
            pqc_public_key=self.pqc_pub,
            suite_id=SUITE, era=ERA, payload=PAYLOAD))

    def test_a_missing_pqc_half_fails(self):
        b = SB.SignatureBundle(self.bundle.classical_sig, None)
        self.assertFalse(b.verify(
            classical_public_key=self.classical_pub,
            pqc_public_key=self.pqc_pub,
            suite_id=SUITE, era=ERA, payload=PAYLOAD))

    def test_a_classical_only_forgery_fails_while_pqc_still_gates(self):
        # the attacker breaks the classical scheme: they can produce a
        # perfectly valid classical signature for ANY payload...
        forged_classical = SB.sign(self.classical, suite_id=SUITE, era=ERA,
                                   payload=b"attacker-chosen payload")
        b = SB.SignatureBundle(forged_classical, self.bundle.pqc_sig)
        # ...but verification is AND over both halves against the real
        # payload, so the bundle still fails:
        self.assertFalse(b.verify(
            classical_public_key=self.classical_pub,
            pqc_public_key=self.pqc_pub,
            suite_id=SUITE, era=ERA, payload=PAYLOAD))
        # and the PQC half alone does not carry the payload either:
        self.assertFalse(SB.verify(self.pqc_pub, self.bundle.pqc_sig,
                                   suite_id=SUITE, era=ERA,
                                   payload=b"attacker-chosen payload"))

    def test_a_tampered_pqc_half_fails(self):
        tampered = bytes([self.bundle.pqc_sig[0] ^ 0xFF]) + self.bundle.pqc_sig[1:]
        b = SB.SignatureBundle(self.bundle.classical_sig, tampered)
        self.assertFalse(b.verify(
            classical_public_key=self.classical_pub,
            pqc_public_key=self.pqc_pub,
            suite_id=SUITE, era=ERA, payload=PAYLOAD))


class ContextBinding(_Keys):
    def test_a_signature_does_not_transfer_to_another_era(self):
        self.assertFalse(SB.verify(self.classical_pub,
                                   self.bundle.classical_sig,
                                   suite_id=SUITE, era=ERA + 1,
                                   payload=PAYLOAD))

    def test_a_signature_does_not_transfer_to_another_suite(self):
        self.assertFalse(SB.verify(self.classical_pub,
                                   self.bundle.classical_sig,
                                   suite_id="bubble-suite-B", era=ERA,
                                   payload=PAYLOAD))

    def test_a_signature_does_not_transfer_to_another_payload(self):
        self.assertFalse(SB.verify(self.classical_pub,
                                   self.bundle.classical_sig,
                                   suite_id=SUITE, era=ERA,
                                   payload=b"different record"))

    def test_one_halves_signature_is_not_replayable_as_the_other(self):
        # the two halves use DIFFERENT keys, so swapping them cannot work
        # even within the same context:
        self.assertFalse(SB.verify(self.classical_pub, self.bundle.pqc_sig,
                                   suite_id=SUITE, era=ERA, payload=PAYLOAD))
        self.assertFalse(SB.verify(self.pqc_pub, self.bundle.classical_sig,
                                   suite_id=SUITE, era=ERA, payload=PAYLOAD))

    def test_context_string_binds_suite_and_era(self):
        self.assertEqual(SB.context_string(suite_id=SUITE, era=ERA),
                         "bubble-sig-v1|bubble-suite-A|era=3")


class ContextValidation(unittest.TestCase):
    """Stage 3 regression: separators must not be forgeable inside fields."""

    def test_suite_id_carrying_a_separator_is_refused(self):
        with self.assertRaises(ValueError):
            SB.context_string(suite_id="a|era=9", era=7)
        with self.assertRaises(ValueError):
            SB.context_string(suite_id="a=b", era=7)

    def test_suite_id_with_trailing_newline_is_refused(self):
        """SB01 coverage: _SUITE_ID_RE uses \\Z not $; $ matches before a
        trailing newline so 'bubble-suite-A\\n' would pass the $ form but must
        fail the \\Z form.  Without this test, the mutant (\\Z -> $) survives."""
        with self.assertRaises(ValueError):
            SB.context_string(suite_id="bubble-suite-A\n", era=0)
        with self.assertRaises(ValueError):
            SB.sign(SB.new_key(), suite_id="bubble-suite-A\n", era=0,
                    payload=b"payload")

    def test_era_must_be_a_non_negative_int(self):
        with self.assertRaises(ValueError):
            SB.context_string(suite_id=SUITE, era="3")
        with self.assertRaises(ValueError):
            SB.context_string(suite_id=SUITE, era=True)
        with self.assertRaises(ValueError):
            SB.context_string(suite_id=SUITE, era=-1)

    def test_valid_tokens_still_bind(self):
        self.assertEqual(SB.context_string(suite_id="bubble-suite-A", era=3),
                         "bubble-sig-v1|bubble-suite-A|era=3")


if __name__ == "__main__":
    unittest.main(verbosity=2)
