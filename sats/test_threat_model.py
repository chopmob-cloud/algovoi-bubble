"""Gate for the threat model: a catalogue that is checkable, not prose.

A threat model that cannot be checked is a document nobody reads twice. So the catalogue is data, and
the gate asserts things a paragraph cannot:

- every asset is covered by at least one threat, and every adversary class is covered at least once;
  an asset with no threat is an unexamined asset;
- every threat names a **control**, and that control's module exists on disk — a threat mitigated by
  code that is not there is a mitigation in a slide;
- every threat carries a **residual**: what remains after the control. "None" is refused, because no
  control in this system eliminates its threat;
- all six STRIDE classes appear, at least twice each, so the model is not one person's favourite lens.
"""

from __future__ import annotations

import os
import unittest

import checkout  # noqa: E402
import threat_model as T

def _root() -> str:
    """Find the directory that really holds the controls, wherever the runner put this file."""
    probe = os.getcwd()
    for _ in range(5):
        if os.path.exists(os.path.join(probe, "shard_seal.py")) and os.path.exists(os.path.join(probe, "bubble_life.py")):
            return probe
        cand = os.path.join(probe, "sats")
        if os.path.exists(os.path.join(cand, "shard_seal.py")):
            return cand
        probe = os.path.dirname(probe)
    return os.getcwd()


ROOT = os.environ.get("SATS_ROOT") or _root()


class ShapeTests(unittest.TestCase):
    def test_ids_are_unique(self) -> None:
        ids = [t.id for t in T.CATALOGUE]
        self.assertEqual(len(ids), len(set(ids)), "duplicate threat ids")

    def test_every_field_is_populated(self) -> None:
        for t in T.CATALOGUE:
            for f in ("id", "name", "stride", "asset", "adversary", "prerequisite",
                      "control", "module", "test", "residual"):
                value = getattr(t, f, None)
                self.assertTrue(value, f"{t.id}: field {f} is empty")

    def test_stride_letters_are_valid(self) -> None:
        for t in T.CATALOGUE:
            self.assertIn(t.stride, set("STRIDE"), f"{t.id}: bad stride class {t.stride}")

    def test_assets_and_adversaries_are_known(self) -> None:
        for t in T.CATALOGUE:
            self.assertIn(t.asset, T.ASSETS, f"{t.id}: unknown asset {t.asset}")
            self.assertIn(t.adversary, T.ADVERSARIES, f"{t.id}: unknown adversary {t.adversary}")

    def test_residual_is_never_claimed_to_be_nothing(self) -> None:
        for t in T.CATALOGUE:
            self.assertNotIn(t.residual.strip().lower(), {"none", "n/a", "-", "nil"},
                             f"{t.id}: claims the threat is fully eliminated")


BOILERPLATE = ("monitoring", "audits", "additional verification", "rate limiting", "noise injection",
               "fallback nodes", "circuit breakers", "post-quantum signatures", "quantum-resistant",
               "digital signatures", "key rotation", "least privilege", "audit trails", "audit logs")

# Which adversary can actually reach which asset. Encodes the domain judgement the model lacks:
# a ciphertext thief cannot repudiate custody, and a stolen device cannot rewrite evidence it never held.
REACHABLE = {
    "confidentiality": {"C1_ciphertext", "C2_host", "C3_device", "ai", "quantum"},
    "authority": {"C1_ciphertext", "C2_host", "insider_agent", "ai"},
    # Evidence is produced by code that came through the release channel and, before that, through a
    # lane: whoever can substitute either can produce a report or a passing test that never ran.
    "evidence": {"C1_ciphertext", "C2_host", "insider_agent", "ai", "quantum", "R1_release", "S1_lane"},
    "availability": {"C2_host", "C3_device", "insider_agent", "ai"},
    "custody": {"C2_host", "C3_device", "ai", "quantum"},
    # The release path is reachable by whoever hands over an archive and by the lane that writes the
    # code; it is not reachable by a ciphertext thief or a quantum attacker, who never see it.
    "release": {"R1_release", "S1_lane", "C2_host"},
}


class SubstanceTests(unittest.TestCase):
    """A catalogue can satisfy every shape rule and still be filler. These tests catch that."""

    def test_residuals_are_sentences_not_labels(self) -> None:
        for t_ in T.CATALOGUE:
            self.assertGreaterEqual(len(t_.residual.split()), 5,
                                    f"{t_.id}: residual '{t_.residual}' is a label, not a residual")

    def test_residuals_are_not_boilerplate(self) -> None:
        for t_ in T.CATALOGUE:
            low = t_.residual.lower()
            for phrase in BOILERPLATE:
                self.assertNotIn(phrase, low, f"{t_.id}: boilerplate residual '{phrase}'")

    def test_the_adversary_can_actually_reach_the_asset(self) -> None:
        for t_ in T.CATALOGUE:
            allowed = REACHABLE[t_.asset]
            self.assertIn(t_.adversary, allowed,
                          f"{t_.id}: {t_.adversary} cannot reach {t_.asset}")

    def test_the_threat_name_says_what_happens(self) -> None:
        for t_ in T.CATALOGUE:
            self.assertGreaterEqual(len(t_.name.split()), 4,
                                    f"{t_.id}: '{t_.name}' is a category, not a threat")


class CoverageTests(unittest.TestCase):
    def test_every_asset_is_examined(self) -> None:
        covered = {t.asset for t in T.CATALOGUE}
        self.assertEqual(sorted(set(T.ASSETS) - covered), [], "assets with no threat")

    def test_every_adversary_is_examined(self) -> None:
        covered = {t.adversary for t in T.CATALOGUE}
        self.assertEqual(sorted(T.ADVERSARIES - covered), [], "adversary classes with no threat")

    def test_every_stride_class_appears_twice(self) -> None:
        for letter in "STRIDE":
            n = sum(1 for t in T.CATALOGUE if t.stride == letter)
            self.assertGreaterEqual(n, 2, f"stride {letter} has {n} threats")

    def test_the_catalogue_has_breadth(self) -> None:
        self.assertGreaterEqual(len(T.CATALOGUE), 32,
                                "the catalogue grew past the 22 domain threats once the release path was examined")

    def test_coverage_reports_one_hundred_percent(self) -> None:
        cov = T.coverage()
        for asset, pct in cov["assets"].items():
            self.assertEqual(pct, 100, f"{asset} coverage is {pct}%")


@unittest.skipUnless(checkout.HAVE_DISPATCH, checkout.NEEDS_DISPATCH)
class ControlExistsTests(unittest.TestCase):
    def test_every_control_module_exists_on_disk(self) -> None:
        missing = T.unverified_modules(T.CATALOGUE, ROOT)
        self.assertEqual(missing, [], f"controls that do not exist: {missing}")

    def test_a_phantom_control_is_detected(self) -> None:
        phantom = T.Threat(id="X1", name="test", stride="S", asset="confidentiality",
                           adversary="C1_ciphertext", prerequisite="p", control="c",
                           module="does_not_exist.py", test="none", residual="r")
        self.assertTrue(T.unverified_modules([phantom], ROOT), "the check must catch a module that is absent")

    def test_the_repository_is_where_the_tests_think_it_is(self) -> None:
        self.assertTrue(os.path.isdir(ROOT), ROOT)
        self.assertTrue(os.path.exists(os.path.join(ROOT, "bubble_life.py")))


class GapTests(unittest.TestCase):
    """A gap is a threat with no defence. The list must not rot, and must not become a wish list."""

    def test_every_gap_names_a_known_asset_and_adversary(self) -> None:
        for g in T.GAPS:
            self.assertIn(g["asset"], T.ASSETS, g["id"])
            self.assertIn(g["adversary"], T.ADVERSARIES, g["id"])
            self.assertIn(g["stride"], set("STRIDE"), g["id"])

    def test_every_gap_explains_why_it_is_uncontrolled(self) -> None:
        for g in T.GAPS:
            self.assertGreaterEqual(len(g["why"].split()), 8, f"{g['id']}: '{g['why']}' explains nothing")
            self.assertGreaterEqual(len(g["prerequisite"].split()), 3, g["id"])

    def test_a_planned_control_that_exists_must_graduate(self) -> None:
        """When the control lands, its row belongs in CATALOGUE with a residual — not in GAPS."""
        open_now = T.open_gaps(ROOT)
        self.assertEqual(open_now, [],
                         f"planned controls now exist: {open_now} — move these rows into CATALOGUE")

    def test_a_phantom_plan_is_detected(self) -> None:
        real = list(T.GAPS)
        try:
            T.GAPS.append({"id": "G99", "name": "x", "stride": "T", "asset": "release",
                           "adversary": "R1_release", "prerequisite": "a b c", "why": "w " * 8,
                           "planned": "threat_model.py"})
            self.assertIn("G99", T.open_gaps(ROOT), "a planned path that exists must be reported")
        finally:
            T.GAPS[:] = real

    def test_gap_ids_do_not_collide_with_threat_ids(self) -> None:
        ids = {t.id for t in T.CATALOGUE} & {g["id"] for g in T.GAPS}
        self.assertEqual(ids, set())


class ReleasePathTests(unittest.TestCase):
    """New threats must point at tests that exist — otherwise the model is decoration."""

    def test_every_release_threat_names_an_existing_test(self) -> None:
        missing = [t.id + ":" + t.test for t in T.CATALOGUE
                   if t.asset in ("release",) and not os.path.exists(os.path.join(ROOT, t.test))]
        self.assertEqual(missing, [])

    def test_the_release_asset_has_a_threat_for_each_way_it_breaks(self) -> None:
        strides = {t.stride for t in T.CATALOGUE if t.asset == "release"}
        self.assertGreaterEqual(len(strides), 3, f"release covered by only {sorted(strides)}")
