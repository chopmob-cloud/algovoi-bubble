# SPDX-License-Identifier: Apache-2.0
"""test_exposure_report.py — executable checks for charter v0.2 S2 / E5."""

import unittest

import exposure_report as ER

HEAD_A = {"height": 100, "tail_hash": "aaa111"}
HEAD_B = {"height": 101, "tail_hash": "bbb222"}


def _report(**over):
    args = dict(eras={1, 2, 3}, destroyed={2}, break_kind="aead",
                chain_head=HEAD_A)
    args.update(over)
    return ER.make_report(**args)


class RegenerationControls(unittest.TestCase):
    def test_numbers_are_computed_not_typed(self):
        r = _report()
        self.assertEqual(r["exposed_count"], 2)  # eras {1,3} survive
        self.assertEqual(r["truly_destroyed_count"], 1)

    def test_a_total_break_also_excludes_destroyed_eras(self):
        # Owner ruling 2026-12-08 (F-3): destroyed eras are not exposed
        # whatever the break kind. Can-fail: reverting to the old 'total'
        # behaviour would report 3 and fail here.
        r = _report(break_kind="total")
        self.assertEqual(r["exposed_count"], 2)
        self.assertEqual(r["exposed_eras"], [1, 3])
        self.assertEqual(r["truly_destroyed_count"], 1)

    def test_an_unknown_break_kind_is_refused(self):
        with self.assertRaises(ER.UnknownBreakKind):
            _report(break_kind="quantum-tunneling")

    def test_a_tampered_number_fails_validation(self):
        r = _report()
        r["exposed_count"] = 99  # typed, not computed
        with self.assertRaises(ER.TamperedReport):
            ER.validate(r)

    def test_a_tampered_exposed_list_fails_validation(self):
        r = _report()
        r["exposed_eras"] = [1, 2, 3]  # includes the destroyed era
        with self.assertRaises(ER.TamperedReport):
            ER.validate(r)


class FreshnessControls_E5(unittest.TestCase):
    def test_every_report_carries_its_chain_head(self):
        r = _report()
        self.assertEqual(r["computed_at_chain_head"], HEAD_A)
        self.assertIn("observed_destroyed", r)

    def test_a_report_missing_chain_head_is_refused_at_creation(self):
        with self.assertRaises(ValueError):
            ER.make_report(eras={1}, destroyed=set(), break_kind="aead",
                           chain_head={"height": 1})

    def test_a_consumer_refuses_a_stale_head(self):
        r = _report(chain_head=HEAD_A)
        with self.assertRaises(ER.StaleReport):
            ER.consume(r, current_chain_head=HEAD_B)

    def test_a_consumer_accepts_a_current_head(self):
        r = _report(chain_head=HEAD_A)
        out = ER.consume(r, current_chain_head=HEAD_A)
        self.assertEqual(out["exposed_count"], 2)

    def test_a_destroy_invalidates_prior_reports(self):
        # before the destroy: report is current
        r = _report(chain_head=HEAD_A, destroyed={2})
        ER.consume(r, current_chain_head=HEAD_A, current_destroyed={2})
        # after the destroy the chain head moved: the SAME report is stale
        with self.assertRaises(ER.StaleReport):
            ER.consume(r, current_chain_head=HEAD_B, current_destroyed={2, 3})

    def test_a_changed_destroyed_set_makes_the_report_stale(self):
        r = _report(chain_head=HEAD_A)
        with self.assertRaises(ER.StaleReport):
            ER.consume(r, current_chain_head=HEAD_A, current_destroyed={2, 3})


if __name__ == "__main__":
    unittest.main(verbosity=2)