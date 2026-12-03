"""T4: the state machine that actually exists - a replay window and an idempotency store.

The campaign row asks for `test_state.py` and names "replay, out-of-order finish, duplicate finish,
stale session, concurrent sessions". There is no session object in this tree: the only state is
`ReplayWindow` and `IdempotencyStore`. The decision taken was to gate what exists and drop the
session language rather than invent a type to have something to test.

That means the row is read honestly:

    replay                 duplicate sequence refused
    out-of-order finish    a sequence inside the window is accepted - that is what a window is for -
                           and one outside it is refused, so the boundary is the claim
    duplicate finish       the same transaction id processed twice is refused
    stale session          no session exists; the equivalent is a sequence older than the window
    concurrent sessions    the same call from several threads, which is where "only once" is actually
                           decided

The last one is the interesting one: both classes read then write, and under the GIL that pair is not
atomic. If a hundred threads can win the same sequence number, the window is a suggestion.
"""

from __future__ import annotations

import os
import threading
import unittest

import sats_core as S


def _race(call, n: int = 64):
    """Fire `call` from n threads as close together as the interpreter allows, collect the wins."""
    wins = []
    lock = threading.Lock()
    barrier = threading.Barrier(n)

    def worker():
        barrier.wait()
        got = call()
        if got:
            with lock:
                wins.append(got)

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return wins


class ReplayWindowTests(unittest.TestCase):
    def test_a_duplicate_sequence_is_refused(self):
        w = S.ReplayWindow()
        self.assertIs(w.accept(42), True, "first use of a fresh sequence must be accepted")
        self.assertIs(w.accept(42), False, "the same sequence a second time must be refused")

    def test_out_of_order_inside_the_window_is_accepted_by_design(self):
        """A window accepts reordering; a counter would not. Pinned so nobody 'fixes' it by accident."""
        w = S.ReplayWindow(capacity=8)
        self.assertIs(w.accept(10), True)
        self.assertIs(w.accept(9), True, "a lower but unseen sequence is still fresh")

    def test_the_window_boundary_is_exact(self):
        w = S.ReplayWindow(capacity=8)
        self.assertIs(w.accept(100), True)
        self.assertIs(w.accept(100 - 7), True, "the oldest sequence still inside the window is fresh")
        self.assertIs(w.accept(100 - 8), False, "one past the window is stale")

    def test_a_sequence_pruned_from_the_set_stays_refused(self):
        """Pruning must not make an old sequence fresh again - the stale rule has to carry it."""
        w = S.ReplayWindow(capacity=4)
        for seq in range(40):
            w.accept(seq)
        self.assertLessEqual(len(w.seen), 8, "the set must stay bounded")
        self.assertIs(w.accept(39), False, "the last accepted sequence is still a replay")
        self.assertIs(w.accept(0), False, "a long-forgotten sequence is stale, not fresh")

    def test_only_one_thread_wins_the_same_sequence(self):
        w = S.ReplayWindow()
        wins = _race(lambda: w.accept(7))
        self.assertEqual(len(wins), 1, f"{len(wins)} threads were told the same sequence was fresh")

    def test_a_negative_sequence_is_not_a_valid_sequence(self):
        w = S.ReplayWindow()
        self.assertIs(w.accept(-1), False, "a sequence below zero is not a number a wire format can carry")


class IdempotencyStoreTests(unittest.TestCase):
    def test_the_same_transaction_id_is_accepted_once(self):
        store = S.IdempotencyStore()
        key = os.urandom(16)
        self.assertIs(store.check_and_set(key), True)
        self.assertIs(store.check_and_set(key), False, "a duplicate finish must be refused")

    def test_distinct_keys_are_all_accepted(self):
        store = S.IdempotencyStore()
        for _ in range(50):
            self.assertIs(store.check_and_set(os.urandom(16)), True)

    def test_only_one_thread_wins_the_same_key(self):
        store = S.IdempotencyStore()
        key = b"txn-" + os.urandom(12)
        wins = _race(lambda: store.check_and_set(key))
        self.assertEqual(len(wins), 1,
                         f"{len(wins)} threads processed the same transaction: 'once' was not enforced")

    def test_a_str_key_is_refused_rather_than_silently_stored(self):
        """Keys are bytes on the wire. A str key would hash differently to the same bytes and never match."""
        store = S.IdempotencyStore()
        with self.assertRaises((TypeError, ValueError)):
            store.check_and_set("txn-1")


if __name__ == "__main__":
    unittest.main()
