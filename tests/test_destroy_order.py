# SPDX-License-Identifier: Apache-2.0
"""test_destroy_order.py — executable checks for charter v0.2 S6 / E2."""

import unittest

import destroy_order as DO


class OrderControls(unittest.TestCase):
    def test_the_store_is_destroyed_before_the_envelope(self):
        store, env = DO.Store(), DO.Envelope()
        store.seal(3, b"k3")
        env.seal(3, b"blob3")
        order = []
        r = DO.execute_destroy(store, env, 3,
                               runner=lambda rec: order.append(rec["step"]))
        self.assertEqual(r["status"], "COMPLETE")
        self.assertEqual(order, [DO.STEP_STORE, DO.STEP_ENVELOPE])

    def test_the_plan_itself_is_store_first(self):
        self.assertEqual(DO.plan_destroy(7), [DO.STEP_STORE, DO.STEP_ENVELOPE])

    def test_each_step_emits_a_distinct_receipt(self):
        store, env = DO.Store(), DO.Envelope()
        store.seal(3, b"k3")
        env.seal(3, b"blob3")
        recs = []
        r = DO.execute_destroy(store, env, 3, runner=recs.append)
        self.assertEqual(len(recs), 2)
        self.assertEqual([x["step"] for x in recs],
                         [DO.STEP_STORE, DO.STEP_ENVELOPE])
        self.assertNotEqual(recs[0]["receipt_id"], recs[1]["receipt_id"])
        self.assertEqual(len({x["receipt_id"] for x in r["receipts"]}), 2)


class InterruptionControls(unittest.TestCase):
    def test_an_interrupted_destroy_reports_INCOMPLETE_not_success(self):
        store, env = DO.Store(), DO.Envelope()
        store.seal(3, b"k3")
        env.seal(3, b"blob3")
        fired = []

        def hostile_runner(rec):
            if rec["step"] == DO.STEP_STORE and not fired:
                fired.append(True)
                raise RuntimeError("crash between steps")

        r = DO.execute_destroy(store, env, 3, runner=hostile_runner)
        self.assertEqual(r["status"], "INCOMPLETE")
        # the store step DID execute (its destroy ran before the runner
        # crashed); the envelope did not — that partial state is exactly
        # why the status is INCOMPLETE, never success
        self.assertEqual(r["completed_steps"], [DO.STEP_STORE])
        # the envelope must NOT have been touched: no recoverable-copy hole
        # is created by reporting success on a partial destroy
        self.assertTrue(env.has(3))

    def test_a_resume_completes_without_redoing_steps(self):
        store, env = DO.Store(), DO.Envelope()
        store.seal(3, b"k3")
        env.seal(3, b"blob3")
        recs = []
        fired = []

        def fail_once(rec):
            if rec["step"] == DO.STEP_STORE and not fired:
                fired.append(True)
                raise RuntimeError("interrupted")

        r1 = DO.execute_destroy(store, env, 3, runner=fail_once)
        self.assertEqual(r1["status"], "INCOMPLETE")
        r2 = DO.execute_destroy(store, env, 3, runner=recs.append)
        self.assertEqual(r2["status"], "COMPLETE")
        r2_store = [x for x in r2["receipts"] if x["step"] == DO.STEP_STORE]
        r2_env = [x for x in r2["receipts"] if x["step"] == DO.STEP_ENVELOPE]
        # the resume did NOT destroy the store again: it reports already_gone
        self.assertEqual([x["outcome"] for x in r2_store], ["already_gone"])
        # the envelope, untouched by the interrupted pass, is destroyed now
        self.assertEqual([x["outcome"] for x in r2_env], ["destroyed"])
        self.assertFalse(store.has(3))
        self.assertFalse(env.has(3))

    def test_destroying_a_missing_era_is_idempotent_not_an_error(self):
        store, env = DO.Store(), DO.Envelope()
        env.seal(3, b"blob3")
        r = DO.execute_destroy(store, env, 3)
        self.assertEqual(r["status"], "COMPLETE")
        r2 = DO.execute_destroy(store, env, 3)
        self.assertEqual(r2["status"], "COMPLETE")


class IrreversibilityControls(unittest.TestCase):
    def test_no_restore_api_exists_on_the_module(self):
        self.assertFalse(DO.has_restore_api(DO))

    def test_the_store_refuses_a_direct_restore(self):
        store = DO.Store()
        store.seal(3, b"k3")
        with self.assertRaises(PermissionError):
            store.restore(3, b"k3")

    def test_a_destroyed_era_cannot_be_opened(self):
        store, env = DO.Store(), DO.Envelope()
        store.seal(3, b"k3")
        env.seal(3, b"blob3")
        DO.execute_destroy(store, env, 3)
        with self.assertRaises(KeyError):
            env.open(3)


if __name__ == "__main__":
    unittest.main(verbosity=2)