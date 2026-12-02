"""Gate for a derived manifest: the table of contents must be computed, not maintained.

`MANIFEST.md` in the reviewed pack listed 190 files while 196 were present — every file added after the
pack was written was missing from the list, and nobody noticed because a hand-written list always
lags. A manifest that is derived cannot lag.

    build(root, exclude=()) -> {"files": [{"path","bytes","sha256"}], "file_count",
                                "total_bytes", "root_hash"}
    write_manifest(root, out_path, exclude=()) -> str
    diff(manifest, root, exclude=()) -> {"added": [...], "removed": [...], "changed": [...]}
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

import bundle_manifest as M


def tree(files: dict) -> str:
    root = tempfile.mkdtemp()
    for rel, data in files.items():
        full = os.path.join(root, rel)
        os.makedirs(os.path.dirname(full) or root, exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(data)
    return root


class BuildTests(unittest.TestCase):
    def test_paths_are_relative_sorted_and_slash_separated(self) -> None:
        root = tree({"b.txt": b"b", "a.txt": b"a", "sub/c.txt": b"c"})
        m = M.build(root)
        self.assertEqual([f["path"] for f in m["files"]], ["a.txt", "b.txt", "sub/c.txt"])

    def test_counts_and_sizes_are_right(self) -> None:
        root = tree({"a.txt": b"abc", "b.txt": b"de"})
        m = M.build(root)
        self.assertEqual(m["file_count"], 2)
        self.assertEqual(m["total_bytes"], 5)

    def test_every_file_carries_its_hash(self) -> None:
        m = M.build(tree({"a.txt": b"abc"}))
        self.assertEqual(m["files"][0]["sha256"],
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_the_root_hash_is_stable_and_sensitive(self) -> None:
        r1 = tree({"a.txt": b"one"})
        r2 = tree({"a.txt": b"one"})
        r3 = tree({"a.txt": b"two"})
        self.assertEqual(M.build(r1)["root_hash"], M.build(r2)["root_hash"])
        self.assertNotEqual(M.build(r1)["root_hash"], M.build(r3)["root_hash"])

    def test_two_builds_are_identical(self) -> None:
        root = tree({"a.txt": b"a", "sub/b.txt": b"bb"})
        self.assertEqual(M.build(root), M.build(root))

    def test_exclusions_are_honoured(self) -> None:
        root = tree({"a.txt": b"a", ".git/config": b"x", "cache/x.bin": b"y"})
        m = M.build(root, exclude={".git", "cache"})
        self.assertEqual([f["path"] for f in m["files"]], ["a.txt"])

    def test_the_manifest_is_json_serialisable(self) -> None:
        json.dumps(M.build(tree({"a.txt": b"a"})))


class DiffTests(unittest.TestCase):
    def test_a_new_file_shows_up_as_added(self) -> None:
        root = tree({"a.txt": b"a"})
        m = M.build(root)
        with open(os.path.join(root, "new.txt"), "wb") as fh:
            fh.write(b"n")
        d = M.diff(m, root)
        self.assertEqual(d["added"], ["new.txt"])
        self.assertEqual(d["changed"], [])
        self.assertEqual(d["removed"], [])

    def test_a_changed_byte_shows_up_as_changed(self) -> None:
        root = tree({"a.txt": b"a"})
        m = M.build(root)
        with open(os.path.join(root, "a.txt"), "wb") as fh:
            fh.write(b"ab")
        self.assertEqual(M.diff(m, root)["changed"], ["a.txt"])

    def test_a_deleted_file_shows_up_as_removed(self) -> None:
        root = tree({"a.txt": b"a", "b.txt": b"b"})
        m = M.build(root)
        os.remove(os.path.join(root, "b.txt"))
        self.assertEqual(M.diff(m, root)["removed"], ["b.txt"])

    def test_an_unchanged_tree_diffs_empty(self) -> None:
        root = tree({"a.txt": b"a"})
        self.assertEqual(M.diff(M.build(root), root),
                         {"added": [], "removed": [], "changed": []})


class WriteTests(unittest.TestCase):
    def test_write_manifest_lands_the_same_bytes_it_computed(self) -> None:
        root = tree({"a.txt": b"a"})
        out = os.path.join(tempfile.mkdtemp(), "MANIFEST.json")   # never inside the tree it describes
        M.write_manifest(root, out)
        with open(out, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), M.build(root))
