"""Gate for bubble_merge: related bubbles get stronger when they fuse; unrelated ones are refused.

    clash(a_dir, b_dir) -> {"related", "kind", "common_prefix", "reason"}
    merge(a_dir, b_dir, out_dir) -> {"out_dir", "relationship", "window", "shared",
                                     "single_parent", "tombstoned", "alive", "stronger_by"}
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest

import bubble_merge as M


def make_bubble(path, *, root="root-a", lineage=("k1",), window=30, eras=(), destroyed=()):
    os.makedirs(path, exist_ok=True)
    with open(os.path.join(path, "lineage.json"), "w", encoding="utf-8") as fh:
        json.dump({"root": root, "path": list(lineage), "window": window}, fh)
    with open(os.path.join(path, "index.json"), "w", encoding="utf-8") as fh:
        json.dump({"destroyed": list(destroyed)}, fh)
    for era in eras:
        with open(os.path.join(path, f"{era:012d}"), "w", encoding="utf-8") as fh:
            fh.write(f"key-for-era-{era}")
    return path


def tree_hash(path):
    h = hashlib.sha256()
    for name in sorted(os.listdir(path)):
        full = os.path.join(path, name)
        h.update(name.encode())
        h.update(open(full, "rb").read())
    return h.hexdigest()


class RelationshipTests(unittest.TestCase):
    def test_different_roots_are_unrelated(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), root="root-a")
        b = make_bubble(tempfile.mkdtemp(), root="root-b")
        self.assertFalse(M.clash(a, b)["related"])

    def test_the_refusal_names_both_roots(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), root="root-a")
        b = make_bubble(tempfile.mkdtemp(), root="root-b")
        with self.assertRaises(M.MergeError) as ctx:
            M.merge(a, b, os.path.join(tempfile.mkdtemp(), "out"))
        self.assertIn("different roots", str(ctx.exception))
        self.assertIn("root-a", str(ctx.exception))

    def test_the_two_kinds_of_no_read_differently(self) -> None:
        """Different roots and divergent paths are different facts; one sentence for both is a false report."""
        a = make_bubble(tempfile.mkdtemp(), root="root-a", lineage=("k1",))
        b = make_bubble(tempfile.mkdtemp(), root="root-b", lineage=("k1",))
        c = make_bubble(tempfile.mkdtemp(), root="root-a", lineage=("kZ",))
        told_different_root = M.clash(a, b)["reason"]
        told_divergent_path = M.clash(a, c)["reason"]
        self.assertIn("different roots", told_different_root)
        self.assertIn("no shared key on the path", told_divergent_path)
        self.assertNotEqual(told_different_root, told_divergent_path)

    def test_a_shared_root_with_diverging_paths_is_a_sibling(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        r = M.clash(a, b)
        self.assertTrue(r["related"])
        self.assertEqual(r["kind"], "sibling")

    def test_a_prefix_path_is_an_ancestor(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1",))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "child"))
        self.assertEqual(M.clash(a, b)["kind"], "ancestor")

    def test_an_identical_path_is_the_same_bubble(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "k2"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "k2"))
        self.assertEqual(M.clash(a, b)["kind"], "same")

    def test_a_bubble_without_a_lineage_cannot_merge(self) -> None:
        a = make_bubble(tempfile.mkdtemp())
        b = tempfile.mkdtemp()
        with self.assertRaises(M.MergeError) as ctx:
            M.clash(a, b)
        self.assertIn("no lineage record", str(ctx.exception))


class StrengthTests(unittest.TestCase):
    def test_a_shared_era_needs_both_parents(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[4])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[4])
        out = os.path.join(tempfile.mkdtemp(), "out")
        M.merge(a, b, out)
        index = json.load(open(os.path.join(out, "index.json"), encoding="utf-8"))
        self.assertEqual(len(index["requires"]["4"]), 2,
                         "a shared era that needs one key is not stronger — it needs both")

    def test_an_era_destroyed_on_either_side_stays_destroyed(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[4], destroyed=[4])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[4])
        out = os.path.join(tempfile.mkdtemp(), "out")
        M.merge(a, b, out)
        self.assertFalse(os.path.exists(os.path.join(out, "000000000004")), "destruction must win")
        self.assertIn(4, json.load(open(os.path.join(out, "index.json"), encoding="utf-8"))["destroyed"])

    def test_destruction_wins_in_either_order(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[4])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[4], destroyed=[4])
        out = os.path.join(tempfile.mkdtemp(), "out")
        M.merge(a, b, out)
        self.assertNotIn(4, M._era_files(out))

    def test_retention_takes_the_shorter_window(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), window=30)
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), window=7)
        out = os.path.join(tempfile.mkdtemp(), "out")
        r = M.merge(a, b, out)
        self.assertEqual(r["window"], 7, "fusion must not extend how long a replica stays readable")

    def test_a_merge_cannot_resurrect_an_era(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1], destroyed=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        M.merge(a, b, out)
        self.assertNotIn(1, M._era_files(out))
        self.assertIn(2, M._era_files(out))


class ProvenanceTests(unittest.TestCase):
    def test_the_child_records_both_parents(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        out = os.path.join(tempfile.mkdtemp(), "out")
        M.merge(a, b, out)
        lin = json.load(open(os.path.join(out, "lineage.json"), encoding="utf-8"))
        self.assertEqual(len(lin["merged_from"]), 2)
        self.assertEqual(lin["relationship"], "sibling")

    def test_the_child_keeps_the_shared_root(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        out = os.path.join(tempfile.mkdtemp(), "out")
        M.merge(a, b, out)
        lin = json.load(open(os.path.join(out, "lineage.json"), encoding="utf-8"))
        self.assertEqual(lin["root"], "root-a")
        self.assertEqual(lin["path"][0], "k1")

    def test_a_one_sided_era_is_named_as_such(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[9])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[8])
        out = os.path.join(tempfile.mkdtemp(), "out")
        r = M.merge(a, b, out)
        self.assertIn(9, r["single_parent"]["left"])
        self.assertIn(8, r["single_parent"]["right"])


class RefusalTests(unittest.TestCase):
    def test_a_refused_merge_writes_nothing(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), root="root-a")
        b = make_bubble(tempfile.mkdtemp(), root="root-b")
        out = os.path.join(tempfile.mkdtemp(), "out")
        with self.assertRaises(M.MergeError):
            M.merge(a, b, out)
        self.assertFalse(os.path.exists(out))

    def test_a_refused_merge_does_not_touch_its_inputs(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), root="root-a", eras=[1])
        b = make_bubble(tempfile.mkdtemp(), root="root-b", eras=[2])
        before = (tree_hash(a), tree_hash(b))
        with self.assertRaises(M.MergeError):
            M.merge(a, b, os.path.join(tempfile.mkdtemp(), "out"))
        self.assertEqual((tree_hash(a), tree_hash(b)), before)

    def test_merging_into_an_existing_bubble_is_refused(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        out = make_bubble(tempfile.mkdtemp(), lineage=("k1", "other"))
        with self.assertRaises(M.MergeError) as ctx:
            M.merge(a, b, out)
        self.assertIn("existing bubble", str(ctx.exception))

    def test_lineage_missing_required_field_is_refused(self) -> None:
        """BM06 coverage: load_lineage must raise MergeError for each missing
        required field (root, path, window). The mutant disables this check
        with 'if False and field not in data'; without this test it survives."""
        import json, tempfile, os
        for missing_field in ("root", "path", "window"):
            d = tempfile.mkdtemp()
            full = {"root": "r", "path": ["k1"], "window": 30}
            del full[missing_field]
            with open(os.path.join(d, "lineage.json"), "w") as fh:
                json.dump(full, fh)
            with self.assertRaises(M.MergeError,
                                   msg=f"missing '{missing_field}' must raise MergeError") as ctx:
                M.load_lineage(d)
            self.assertIn(missing_field, str(ctx.exception))

    def test_a_failed_merge_leaves_no_partial_bubble(self) -> None:
        """L3: a failure mid-copy must not leave a partial bubble behind."""
        import unittest.mock as _mock
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1, 2])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[3])
        out = os.path.join(tempfile.mkdtemp(), "out")
        with _mock.patch("bubble_merge.shutil.copy2",
                         side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                M.merge(a, b, out)
        self.assertFalse(os.path.exists(out))


if __name__ == "__main__":
    unittest.main()
