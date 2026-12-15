# SPDX-License-Identifier: Apache-2.0
"""test_canary.py — executable checks for charter v0.2 S1 / E8 (proven erasure)."""

import unittest

import canary as C


class ErasureProofControls(unittest.TestCase):
    def test_a_refused_open_with_no_key_file_is_a_valid_proof(self):
        def opener():
            raise C.EraDestroyed("era 3 destroyed")
        r = C.prove_erasure(era=3, open_canary=opener, key_file_exists=False)
        self.assertEqual(r["open_attempt"], "REFUSED")
        self.assertTrue(r["proof_valid"])

    def test_the_refusal_is_recorded_with_its_error(self):
        def opener():
            raise C.EraDestroyed("era 3 destroyed")
        r = C.prove_erasure(era=3, open_canary=opener, key_file_exists=False)
        self.assertIn("EraDestroyed", r["refusal_detail"])
        self.assertIn("era 3 destroyed", r["refusal_detail"])

    def test_a_store_that_still_opens_is_EXPOSED_not_proven(self):
        def opener():
            return b"plaintext"  # the canary opened: erasure failed
        r = C.prove_erasure(era=3, open_canary=opener, key_file_exists=False)
        self.assertEqual(r["open_attempt"], "EXPOSED")
        self.assertFalse(r["proof_valid"])

    def test_a_surviving_key_file_fails_the_proof(self):
        def opener():
            raise C.EraDestroyed("era 3 destroyed")
        r = C.prove_erasure(era=3, open_canary=opener, key_file_exists=True)
        self.assertEqual(r["open_attempt"], "REFUSED")
        self.assertFalse(r["proof_valid"])  # key file still present

    def test_a_non_EraDestroyed_error_counts_as_refused(self):
        def opener():
            raise KeyError("era 3 destroyed")
        r = C.prove_erasure(era=3, open_canary=opener, key_file_exists=False)
        self.assertEqual(r["open_attempt"], "REFUSED")
        self.assertTrue(r["proof_valid"])

    def test_a_missing_key_file_is_a_refusal(self):
        def opener():
            raise FileNotFoundError("key file gone")
        r = C.prove_erasure(era=3, open_canary=opener, key_file_exists=False)
        self.assertEqual(r["open_attempt"], "REFUSED")
        self.assertTrue(r["proof_valid"])

    def test_an_unrelated_fault_does_not_prove_erasure(self):
        def opener():
            raise ConnectionResetError("network store dropped")
        r = C.prove_erasure(era=3, open_canary=opener, key_file_exists=False)
        self.assertEqual(r["open_attempt"], "UNEXPECTED")
        self.assertFalse(r["proof_valid"])

    def test_a_non_callable_opener_raises(self):
        with self.assertRaises(TypeError):
            C.prove_erasure(era=3, open_canary=None, key_file_exists=False)

    def test_a_non_bool_key_file_exists_raises(self):
        def opener():
            raise C.EraDestroyed("gone")
        with self.assertRaises(TypeError):
            C.prove_erasure(era=3, open_canary=opener, key_file_exists=None)


class PerEraControls(unittest.TestCase):
    def test_one_canary_per_destroyed_era(self):
        attempts = []

        def canary_for(era):
            def opener():
                attempts.append(era)
                raise C.EraDestroyed(f"era {era} destroyed")
            return opener

        out = C.prove_all_destroyed_eras(
            destroyed_eras={1, 3, 5}, canary_for=canary_for,
            key_file_exists=lambda e: False)
        self.assertEqual(sorted(attempts), [1, 3, 5])
        self.assertEqual(len(out["records"]), 3)
        self.assertTrue(out["all_proven"])

    def test_one_surviving_key_file_fails_the_whole_proof(self):
        def opener():
            raise C.EraDestroyed("gone")
        out = C.prove_all_destroyed_eras(
            destroyed_eras={1, 3}, canary_for=lambda e: opener,
            key_file_exists=lambda e: e == 3)  # era 3's key file survived
        self.assertFalse(out["all_proven"])
        by_era = {r["era"]: r for r in out["records"]}
        self.assertTrue(by_era[1]["proof_valid"])
        self.assertFalse(by_era[3]["proof_valid"])

    def test_an_empty_destroyed_set_proves_nothing(self):
        out = C.prove_all_destroyed_eras(
            destroyed_eras=set(), canary_for=lambda e: None,
            key_file_exists=lambda e: False)
        self.assertFalse(out["all_proven"])
        self.assertEqual(out["records"], [])


def _refusing_opener():
    raise C.EraDestroyed("gone")


class ErasureInputValidation(unittest.TestCase):
    def test_a_negative_era_is_refused(self):
        with self.assertRaises(ValueError):
            C.prove_erasure(era=-1, open_canary=_refusing_opener,
                            key_file_exists=False)

    def test_a_bool_era_is_refused(self):
        with self.assertRaises(ValueError):
            C.prove_erasure(era=True, open_canary=_refusing_opener,
                            key_file_exists=False)

    def test_a_string_era_is_refused(self):
        with self.assertRaises(ValueError):
            C.prove_erasure(era="x", open_canary=_refusing_opener,
                            key_file_exists=False)

    def test_a_none_era_is_refused(self):
        with self.assertRaises(ValueError):
            C.prove_erasure(era=None, open_canary=_refusing_opener,
                            key_file_exists=False)

    def test_a_string_destroyed_eras_is_refused(self):
        with self.assertRaises(TypeError):
            C.prove_all_destroyed_eras(
                destroyed_eras="12", canary_for=lambda e: None,
                key_file_exists=lambda e: False)

    def test_duplicate_eras_are_refused(self):
        with self.assertRaises(ValueError):
            C.prove_all_destroyed_eras(
                destroyed_eras=[1, 1], canary_for=lambda e: None,
                key_file_exists=lambda e: False)

    def test_an_invalid_era_in_the_batch_is_refused(self):
        with self.assertRaises(ValueError):
            C.prove_all_destroyed_eras(
                destroyed_eras=[1, -1], canary_for=lambda e: None,
                key_file_exists=lambda e: False)

    def test_a_non_callable_canary_for_is_refused(self):
        with self.assertRaises(TypeError):
            C.prove_all_destroyed_eras(
                destroyed_eras=[1], canary_for=None,
                key_file_exists=lambda e: False)

    def test_a_non_callable_key_file_exists_is_refused(self):
        with self.assertRaises(TypeError):
            C.prove_all_destroyed_eras(
                destroyed_eras=[1], canary_for=lambda e: None,
                key_file_exists=None)


if __name__ == "__main__":
    unittest.main(verbosity=2)