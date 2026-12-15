# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the gen_chain_catalogue.build_index() collision guard.

A join that silently resolves an ambiguous slot by insertion order is the defect
this hardening removes, so the guard must be able to fail. Two directions are
pinned:
  * a synthetic distinct-key collision makes build_index() raise, and
  * the real, committed habitat table stays collision-free (no false positive).
"""
import unittest

import chain_context as CC
import gen_chain_catalogue as G


class TestBuildIndexCollisionGuard(unittest.TestCase):
    def setUp(self):
        self._saved = dict(CC.HABITAT_PROVENANCE)

    def tearDown(self):
        CC.HABITAT_PROVENANCE.clear()
        CC.HABITAT_PROVENANCE.update(self._saved)

    def test_real_data_is_collision_free(self):
        # Must not raise: the committed habitat table has no ambiguous slot.
        by_id, by_slug, by_name = G.build_index()
        self.assertGreater(len(by_id), 0)
        self.assertGreater(len(by_slug), 0)
        self.assertGreater(len(by_name), 0)

    def test_by_id_collision_raises(self):
        # Two distinct eip155 habitats sharing one chain_id is ambiguous.
        CC.HABITAT_PROVENANCE["__t_a__"] = {"kind": "eip155", "chain_id": 999999999}
        CC.HABITAT_PROVENANCE["__t_b__"] = {"kind": "eip155", "chain_id": 999999999}
        with self.assertRaises(SystemExit):
            G.build_index()

    def test_by_slug_name_collision_raises(self):
        # "__t-x__" and "__t_x__" both normalise to "tx" -> ambiguous slot.
        CC.HABITAT_PROVENANCE["__t-x__"] = {"kind": "named"}
        CC.HABITAT_PROVENANCE["__t_x__"] = {"kind": "named"}
        with self.assertRaises(SystemExit):
            G.build_index()

    def test_claim_helper_both_directions(self):
        store: dict = {}
        G._claim(store, "slot", "key", "test")
        G._claim(store, "slot", "key", "test")  # same key again: must not raise
        self.assertEqual(store["slot"], "key")
        with self.assertRaises(SystemExit):
            G._claim(store, "slot", "other", "test")  # distinct key: must raise

    def test_covered_plus_unlisted_equals_habitats(self):
        # A gecko_id shared by a chain and its sibling (Ontology/OntologyEVM,
        # Somnia/Somnia Tokyo) must not bind one habitat to two chains, so
        # covered chains + unlisted habitats == total habitats (116). Before
        # the specificity fix this read 117 + 1 = 118.
        _block, facts = G.render()
        self.assertEqual(
            facts["covered"] + len(facts["unlisted"]),
            len(CC.HABITAT_PROVENANCE),
        )


if __name__ == "__main__":
    unittest.main()