"""Gate for the server-side suite floor: the refusals are the deliverable, so each one is pinned.

`suite_floor` holds no crypto. It holds the two decisions the protocol does not make: what counts as a
weaker suite, and what the server does when the negotiation lands on one. Both are policy, both are
invisible until something goes wrong, so the gate calls selection through a spy selector and asserts the
policy *around* it — including that an unknown floor is refused before the spy is ever reached, because a
floor accepted-but-ignored looks identical to a floor that works.
"""

from __future__ import annotations

import unittest

import suite_floor as F


class OrderTests(unittest.TestCase):
    def test_the_order_is_the_documented_one(self):
        self.assertEqual(F.SUITE_ORDER, ("sats/0", "sats/1"))

    def test_rank_is_monotonic_over_the_order(self):
        ranks = [F.rank(s) for s in F.SUITE_ORDER]
        self.assertEqual(ranks, sorted(ranks))
        self.assertEqual(len(set(ranks)), len(ranks), "two suites share a rank")

    def test_rank_refuses_every_near_miss(self):
        for name in ("SATS/1", " sats/1", "sats/1 ", "sats/1-legacy", "sats/9", "sats/1\u00a0", ""):
            with self.subTest(name=repr(name)):
                with self.assertRaises(ValueError):
                    F.rank(name)

    def test_the_error_types_are_value_errors(self):
        """Callers already catch ValueError around selection; policy refusals must not escape that net."""
        self.assertTrue(issubclass(F.FloorError, ValueError))
        self.assertTrue(issubclass(F.NoCommonSuite, ValueError))


class SpySelector:
    def __init__(self, answer=None, raises=None):
        self.answer = answer
        self.raises = raises
        self.calls = []

    def __call__(self, client_suites, server_suites):
        self.calls.append((client_suites, server_suites))
        if self.raises is not None:
            raise self.raises
        return self.answer


class NoFloorTests(unittest.TestCase):
    def test_no_floor_delegates_and_returns_the_selector_answer(self):
        spy = SpySelector(answer="sats/1")
        got = F.select_with_floor(["sats/0", "sats/1"], ["sats/1"], selector=spy)
        self.assertEqual(got, "sats/1")
        self.assertEqual(len(spy.calls), 1, "the selector must be called exactly once")

    def test_the_selector_receives_the_lists_as_given(self):
        client, server = ["sats/0", "sats/1"], ["sats/1"]
        spy = SpySelector(answer="sats/1")
        F.select_with_floor(client, server, selector=spy)
        got_client, got_server = spy.calls[0]
        self.assertEqual(got_client, client)
        self.assertEqual(got_server, server)
        self.assertEqual(client, ["sats/0", "sats/1"])
        self.assertEqual(server, ["sats/1"])

    def test_the_default_selector_prefers_the_client_order(self):
        self.assertEqual(F.select_with_floor(["sats/0", "sats/1"], ["sats/1", "sats/0"]), "sats/0")

    def test_the_default_selector_refuses_no_overlap(self):
        with self.assertRaises(F.NoCommonSuite):
            F.select_with_floor(["sats/0"], ["sats/1"])

    def test_an_injected_selectors_exception_propagates_unchanged(self):
        err = KeyError("upstream")
        with self.assertRaises(KeyError):
            F.select_with_floor(["sats/0"], ["sats/0"], selector=SpySelector(raises=err))


class FloorTests(unittest.TestCase):
    def test_a_selection_equal_to_the_floor_is_allowed(self):
        self.assertEqual(
            F.select_with_floor(["sats/1"], ["sats/1"], floor="sats/1", selector=SpySelector(answer="sats/1")),
            "sats/1")

    def test_a_selection_above_the_floor_is_allowed(self):
        self.assertEqual(
            F.select_with_floor(["sats/1"], ["sats/1"], floor="sats/0", selector=SpySelector(answer="sats/1")),
            "sats/1")

    def test_a_selection_below_the_floor_is_refused_and_names_both(self):
        with self.assertRaises(F.FloorError) as ctx:
            F.select_with_floor(["sats/0"], ["sats/0"], floor="sats/1", selector=SpySelector(answer="sats/0"))
        msg = str(ctx.exception)
        self.assertIn("sats/0", msg)
        self.assertIn("sats/1", msg)

    def test_the_floor_is_honoured_whatever_the_order_of_the_lists(self):
        """The client's order decides *which* suite; the floor decides whether that answer is acceptable."""
        for client in (["sats/0", "sats/1"], ["sats/0"]):
            with self.subTest(client=client):
                with self.assertRaises(F.FloorError):
                    F.select_with_floor(client, ["sats/0"], floor="sats/1")


class RefusalOrderTests(unittest.TestCase):
    def test_an_unknown_floor_is_refused_before_selection(self):
        spy = SpySelector(answer="sats/1")
        with self.assertRaises(ValueError) as ctx:
            F.select_with_floor(["sats/1"], ["sats/1"], floor="sats/9", selector=spy)
        self.assertEqual(spy.calls, [], "selection ran before the floor was validated")
        self.assertNotIsInstance(ctx.exception, F.FloorError,
                                 "an unknown floor is a caller error, not a policy refusal")

    def test_a_blank_floor_is_not_no_floor(self):
        spy = SpySelector(answer="sats/1")
        with self.assertRaises(ValueError):
            F.select_with_floor(["sats/1"], ["sats/1"], floor="", selector=spy)
        self.assertEqual(spy.calls, [], "a blank floor must not reach selection")

    def test_the_inputs_survive_a_policy_refusal(self):
        client, server = ["sats/0"], ["sats/0"]
        with self.assertRaises(F.FloorError):
            F.select_with_floor(client, server, floor="sats/1")
        self.assertEqual(client, ["sats/0"])
        self.assertEqual(server, ["sats/0"])


if __name__ == "__main__":
    unittest.main()
