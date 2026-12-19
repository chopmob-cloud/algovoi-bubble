# SPDX-License-Identifier: Apache-2.0
"""Tests for the anchored pending-intent journal."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from unittest import mock
from pathlib import Path

import era_pending_intent as PI

MAC = b"pending-test-mac-key-0123456789abcdef"


class PendingJournalTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.path = Path(self.td.name) / "pending.jsonl"
        self.anchor = Path(self.td.name) / "pending.anchor.json"

    def _journal(self, **kwargs):
        return PI.PendingJournal(
            self.path, mac_key=MAC, anchor_path=self.anchor, **kwargs,
        )

    def _cert(self, **kwargs):
        params = dict(
            action_class="drift", action_digest="ab" * 32, threshold=2,
            created_epoch=20, ttl_epochs=2, veto_window=1, vetoable=True,
        )
        params.update(kwargs)
        return PI.make_certificate(**params)

    def test_append_replay_restart_and_rates(self):
        cert = self._cert()
        j = self._journal()
        j.append("cert", cert.to_dict())
        j.append("veto", {"cert_id": cert.cert_id, "voter_id": "v1", "epoch": 20})
        j.append("rate", {"bucket": "reconstruct", "epoch": 20})
        state = j.state()
        self.assertIn(cert.cert_id, state["certificates"])
        self.assertEqual(state["vetoes"][cert.cert_id], {"v1"})
        self.assertEqual(state["rates"]["reconstruct"], 1)
        self.assertEqual(state["rate_epochs"]["reconstruct"], {20: 1})
        j2 = self._journal()
        self.assertEqual(j2.verify()["seq"], 3)
        self.assertIn(cert.cert_id, j2.state()["certificates"])

    def test_edit_in_journal_refused(self):
        j = self._journal()
        cert = self._cert()
        j.append("cert", cert.to_dict())
        raw = self.path.read_text(encoding="utf-8")
        self.path.write_text(raw.replace(cert.cert_id, "0" * len(cert.cert_id)), encoding="utf-8")
        with self.assertRaises(PI.PendingJournalError):
            self._journal()

    def test_tail_truncation_refused_by_anchor(self):
        j = self._journal()
        c1 = self._cert()
        c2 = self._cert()
        j.append("cert", c1.to_dict())
        records = self.path.read_text(encoding="utf-8").splitlines()
        j.append("cert", c2.to_dict())
        self.path.write_text(records[0] + "\n", encoding="utf-8")
        with self.assertRaises(PI.PendingJournalError):
            self._journal()

    def test_missing_anchor_or_missing_journal_refused(self):
        j = self._journal()
        cert = self._cert()
        j.append("cert", cert.to_dict())
        # Simulate the anchor being removed after a non-empty journal exists.
        self.anchor.unlink()
        with self.assertRaises(PI.PendingJournalError):
            self._journal()

    def test_expected_head_regression_refused(self):
        j = self._journal()
        cert = self._cert()
        j.append("cert", cert.to_dict())
        old_head = j.verify()
        j.append("rate", {"bucket": "b", "epoch": 20})
        with self.assertRaises(PI.PendingJournalError):
            self._journal(expected_head=old_head)
        self.assertEqual(self._journal(expected_head=j.verify()).verify(), j.verify())

    def test_duplicate_or_reused_certificate_state_refused(self):
        j = self._journal()
        cert = self._cert()
        j.append("cert", cert.to_dict())
        with self.assertRaisesRegex(PI.PendingJournalError, "duplicate certificate"):
            j.append("cert", cert.to_dict())
        self.assertEqual(j.verify()["seq"], 1)
        p2 = Path(self.td.name) / "pending2.jsonl"
        a2 = Path(self.td.name) / "pending2.anchor.json"
        j2 = PI.PendingJournal(p2, mac_key=MAC, anchor_path=a2)
        data = cert.to_dict()
        data["cert_id"] = "second-certificate"
        other = PI.PendingCertificate.from_dict(data)
        j2.append("cert", cert.to_dict())
        with self.assertRaisesRegex(PI.PendingJournalError, "reused certificate nonce"):
            j2.append("cert", other.to_dict())
        self.assertEqual(j2.verify()["seq"], 1)

    def test_deleted_head_record_refused(self):
        j = self._journal()
        j.append("rate", {"bucket": "b1", "epoch": 20})
        j.append("rate", {"bucket": "b2", "epoch": 20})
        lines = self.path.read_text(encoding="utf-8").splitlines()
        self.path.write_text(lines[1] + "\n", encoding="utf-8")
        with self.assertRaises(PI.PendingJournalError):
            self._journal()

    def test_duplicate_veto_and_veto_after_finalize_refused_in_replay(self):
        cert = self._cert()
        j = self._journal()
        j.append("cert", cert.to_dict())
        j.append("veto", {"cert_id": cert.cert_id, "voter_id": "v1", "epoch": 20})
        with self.assertRaisesRegex(PI.PendingJournalError, "duplicate veto"):
            j.append("veto", {"cert_id": cert.cert_id, "voter_id": "v1", "epoch": 20})
        c2 = self._cert()
        j.append("cert", c2.to_dict())
        with self.assertRaisesRegex(PI.PendingJournalError, "finalize after veto"):
            j.append("finalize", {"cert_id": cert.cert_id, "epoch": 21, "accepted_count": 2})
        c3 = self._cert()
        j.append("cert", c3.to_dict())
        j.append("finalize", {"cert_id": c3.cert_id, "epoch": 21, "accepted_count": 2})
        with self.assertRaisesRegex(PI.PendingJournalError, "veto after finalization"):
            j.append("veto", {"cert_id": c3.cert_id, "voter_id": "v1", "epoch": 20})

    def test_short_write_is_refused_and_journal_stays_loadable(self):
        j = self._journal()
        j.append("rate", {"bucket": "b", "epoch": 20})
        calls = []

        def fake_write(fd, data):
            calls.append(len(data))
            return len(data) // 2 if len(calls) == 1 else 0

        with mock.patch.object(PI.os, "write", side_effect=fake_write):
            with self.assertRaises(PI.PendingJournalError):
                j.append("rate", {"bucket": "b2", "epoch": 20})
        self.assertEqual(self._journal().verify()["seq"], 1)

    def test_stale_anchor_tmp_does_not_block_or_get_touched(self):
        j = self._journal()
        tmp = self.anchor.with_name(self.anchor.name + ".tmp")
        tmp.write_text("sentinel", encoding="utf-8")
        j.append("rate", {"bucket": "b", "epoch": 20})
        self.assertEqual(tmp.read_text(encoding="utf-8"), "sentinel")
        self.assertEqual(j.verify()["seq"], 1)
        tmp.unlink()

    def test_anchor_failure_rolls_back_journal_append(self):
        j = self._journal()
        j.append("rate", {"bucket": "b", "epoch": 20})
        with mock.patch.object(j, "_write_anchor", side_effect=RuntimeError("disk full")):
            with self.assertRaisesRegex(RuntimeError, "disk full"):
                j.append("rate", {"bucket": "b", "epoch": 21})
        self.assertEqual(j.verify()["seq"], 1)
        self.assertEqual(j.state()["rates"]["b"], 1)
        j.append("rate", {"bucket": "b", "epoch": 21})
        self.assertEqual(j.verify()["seq"], 2)

    def test_recover_anchor_after_crash_and_refuses_non_prefix_anchor(self):
        j = self._journal()
        j.append("rate", {"bucket": "b", "epoch": 20})
        with mock.patch.object(j, "_write_anchor", side_effect=KeyboardInterrupt()):
            with self.assertRaises(KeyboardInterrupt):
                j.append("rate", {"bucket": "b", "epoch": 21})
        with self.assertRaises(PI.PendingJournalError):
            j.verify()
        anchor = json.loads(self.anchor.read_text(encoding="utf-8"))
        self.assertEqual(anchor["seq"], 1)
        head = j.recover_anchor()
        self.assertEqual(head["seq"], 2)
        self.assertEqual(j.verify()["seq"], 2)
        # A non-prefix anchor must not be blessed by recovery.
        j2_path = Path(self.td.name) / "recover-bad.jsonl"
        j2_anchor = Path(self.td.name) / "recover-bad.anchor.json"
        j2 = PI.PendingJournal(j2_path, mac_key=MAC, anchor_path=j2_anchor)
        j2.append("rate", {"bucket": "b", "epoch": 20})
        bad = json.loads(j2_anchor.read_text(encoding="utf-8"))
        bad["mac"] = "11" * 32
        j2_anchor.write_text(json.dumps(bad), encoding="utf-8")
        with self.assertRaisesRegex(PI.PendingJournalError, "not a prefix"):
            j2.recover_anchor()

    def test_fresh_process_recovery_after_crash_window(self):
        j = self._journal()
        j.append("rate", {"bucket": "b", "epoch": 20})
        with mock.patch.object(j, "_write_anchor", side_effect=KeyboardInterrupt()):
            with self.assertRaises(KeyboardInterrupt):
                j.append("rate", {"bucket": "b", "epoch": 21})
        with self.assertRaisesRegex(PI.PendingJournalError, "does not match anchor"):
            self._journal()
        recovered = PI.PendingJournal.recover(
            self.path, mac_key=MAC, anchor_path=self.anchor,
        )
        self.assertEqual(recovered.verify()["seq"], 2)
        self.assertEqual(recovered.state()["rates"]["b"], 2)
        self.assertEqual(self._journal().verify()["seq"], 2)

    def test_fresh_process_recovery_refuses_non_prefix_anchor(self):
        j = self._journal()
        j.append("rate", {"bucket": "b", "epoch": 20})
        anchor = json.loads(self.anchor.read_text(encoding="utf-8"))
        anchor["mac"] = "11" * 32
        self.anchor.write_text(json.dumps(anchor), encoding="utf-8")
        with self.assertRaisesRegex(PI.PendingJournalError, "not a prefix"):
            PI.PendingJournal.recover(self.path, mac_key=MAC, anchor_path=self.anchor)

    def test_fresh_process_recovery_refuses_missing_anchor(self):
        j = self._journal()
        for _ in range(3):
            j.append("rate", {"bucket": "b", "epoch": 20})
        self.anchor.unlink()
        with self.assertRaisesRegex(PI.PendingJournalError, "no anchor"):
            PI.PendingJournal.recover(self.path, mac_key=MAC, anchor_path=self.anchor)
        lines = self.path.read_text(encoding="utf-8").splitlines()
        self.path.write_text(lines[0] + "\n", encoding="utf-8")
        with self.assertRaisesRegex(PI.PendingJournalError, "no anchor"):
            PI.PendingJournal.recover(self.path, mac_key=MAC, anchor_path=self.anchor)

    def test_fresh_process_recovery_after_first_append_crash(self):
        j = self._journal()
        self.assertEqual(json.loads(self.anchor.read_text(encoding="utf-8"))["seq"], 0)
        with mock.patch.object(j, "_write_anchor", side_effect=KeyboardInterrupt()):
            with self.assertRaises(KeyboardInterrupt):
                j.append("rate", {"bucket": "b", "epoch": 20})
        recovered = PI.PendingJournal.recover(
            self.path, mac_key=MAC, anchor_path=self.anchor,
        )
        self.assertEqual(recovered.verify()["seq"], 1)

    def test_invalid_expected_head_and_non_int_version_refused(self):
        with self.assertRaises(PI.PendingJournalError):
            PI.PendingJournal(self.path, mac_key=MAC, anchor_path=self.anchor,
                              expected_head=["seq", 1])
        with self.assertRaises(PI.PendingJournalError):
            PI.PendingJournal(self.path, mac_key=MAC, anchor_path=self.anchor,
                              expected_head={"seq": True, "mac": PI._EMPTY_PREV})
        with self.assertRaises(PI.PendingJournalError):
            PI.PendingJournal(self.path, mac_key=MAC, anchor_path=self.anchor,
                              expected_head={"seq": 0, "mac": "zz"})

    def test_empty_anchor_mac_and_empty_expected_head_refused(self):
        with self.assertRaisesRegex(PI.PendingJournalError, "empty anchor"):
            self.anchor.write_text(json.dumps({"seq": 0, "mac": "11" * 32}), encoding="utf-8")
            self._journal()
        self.anchor.unlink()
        with self.assertRaises(PI.PendingJournalError):
            PI.PendingJournal(
                self.path, mac_key=MAC, anchor_path=self.anchor,
                expected_head={"seq": 0, "mac": "22" * 32},
            )
        PI.PendingJournal(
            self.path, mac_key=MAC, anchor_path=self.anchor,
            expected_head={"seq": 0, "mac": PI._EMPTY_PREV},
        )

    def test_relative_paths_are_normalised(self):
        j = PI.PendingJournal(
            "relative-custody-test.jsonl", mac_key=MAC,
            anchor_path="relative-custody-test.anchor.json",
        )
        self.assertTrue(j.path.is_absolute())
        self.assertTrue(j.anchor_path.is_absolute())
        j.append("rate", {"bucket": "b", "epoch": 1})
        self.assertEqual(j.verify()["seq"], 1)
        j.path.unlink()
        j.anchor_path.unlink()
        Path(str(j.path) + ".lock").unlink(missing_ok=True)

    def test_make_certificate_non_string_digest_refused(self):
        with self.assertRaises(PI.PendingError):
            PI.make_certificate(
                action_class="drift", action_digest=123, threshold=2,
                created_epoch=20, ttl_epochs=2, veto_window=1, vetoable=True,
            )

    def test_symlink_recheck_applies_after_construction(self):
        j = self._journal()
        j.append("rate", {"bucket": "b", "epoch": 20})
        with mock.patch.object(PI.os.path, "islink", side_effect=lambda p: str(p) == str(self.anchor)):
            with self.assertRaises(PI.PendingJournalError):
                j.verify()

    def test_concurrent_veto_and_finalize_cannot_both_land(self):
        for round_no in range(8):
            j = self._journal() if round_no == 0 else PI.PendingJournal(
                Path(self.td.name) / f"race{round_no}.jsonl", mac_key=MAC,
                anchor_path=Path(self.td.name) / f"race{round_no}.anchor.json",
            )
            cert = self._cert()
            j.append("cert", cert.to_dict())
            barrier = threading.Barrier(2)
            outcomes = {}

            def veto():
                barrier.wait()
                try:
                    j.append("veto", {"cert_id": cert.cert_id, "voter_id": "v1", "epoch": 20})
                    outcomes["veto"] = "ok"
                except PI.PendingJournalError:
                    outcomes["veto"] = "refused"

            def finalize():
                barrier.wait()
                try:
                    j.append("finalize", {"cert_id": cert.cert_id, "epoch": 21, "accepted_count": 2})
                    outcomes["finalize"] = "ok"
                except PI.PendingJournalError:
                    outcomes["finalize"] = "refused"

            threads = [threading.Thread(target=veto), threading.Thread(target=finalize)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(sorted(outcomes.values()), ["ok", "refused"])
            state = j.state()
            if "veto" in outcomes and outcomes["veto"] == "ok":
                self.assertIn(cert.cert_id, state["vetoes"])
                self.assertNotIn(cert.cert_id, state["finalized"])
            else:
                self.assertIn(cert.cert_id, state["finalized"])
                self.assertNotIn(cert.cert_id, state["vetoes"])

    def test_malformed_certificate_and_bad_arguments(self):
        with self.assertRaises(PI.PendingError):
            self._cert(threshold=1)
        with self.assertRaises(PI.PendingError):
            self._cert(threshold=256)
        with self.assertRaises(PI.PendingError):
            self._cert(vetoable=False, veto_window=1)
        with self.assertRaises(PI.PendingError):
            self._cert(ttl_epochs=1, veto_window=1)
        j = self._journal()
        with self.assertRaises(PI.PendingJournalError):
            j.append("unknown", {})
        with self.assertRaises(PI.PendingJournalError):
            PI.PendingJournal(self.path, mac_key=b"short", anchor_path=self.anchor)

    def test_concurrent_appends_are_serialised(self):
        j = self._journal()
        errors = []

        def worker(index):
            try:
                j.append("rate", {"bucket": f"b{index}", "epoch": 20})
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(self._journal().verify()["seq"], 12)


if __name__ == "__main__":
    unittest.main()
