"""Gate for G2: the nightly packer — a dated, signed, self-verifying copy of the tree.

The pack is only useful if it can be checked by someone who never saw the source tree. So the gate
builds a small tree with known contents, packs it, then attacks the pack four ways and requires each
attack to be caught and named.

Contract under test — `pack_bubble` (new module):

    DEFAULT_EXCLUDE = ("work", "results", "__pycache__", ".git", ".tmp.driveupload")

    class PackError(ValueError)

    def build_pack(src_root: str, out_dir: str, *, priv_key: str, pub_key: str,
                   date: str | None = None,
                   exclude: tuple[str, ...] = DEFAULT_EXCLUDE) -> dict

    def verify_pack(pack_dir: str, pub_key: str) -> dict

    def prune(out_root: str, pub_key: str, keep: int = 14) -> dict

`build_pack` produces `<out_dir>/<date>/` containing:

    tree/           the copied source tree, minus the excluded top-level names
    manifest.json   {"version": 1, "date": "YYYY-MM-DD", "file_count": int, "total_bytes": int,
                     "files": [{"path": "a/b.txt", "size": int, "sha256": hex}, ...]}
                    sorted by path, paths relative to tree/ with "/" separators
    manifest.sig    written by `bubble_sign.sign_manifest(pack_dir, priv_key)`

and returns `{"ok": True, "pack_dir": str, "date": str, "file_count": int, "total_bytes": int,
"manifest_sha256": str}`. If the pack does not verify immediately after signing, `build_pack` raises
`PackError` and leaves the directory renamed to `<date>.failed`.

`verify_pack` recomputes every hash from disk, compares against the manifest (missing file, extra
file, size mismatch and hash mismatch are each named with the offending path), then calls
`bubble_sign.verify_manifest(pack_dir, pub_key)`. It returns
`{"ok": bool, "reasons": [str], "file_count": int, "total_bytes": int}` and never raises on a bad
pack.

`prune` deletes the oldest dated directories under `out_root` beyond `keep`, but **only** those whose
own `verify_pack` passes. An unverified pack is kept and reported. Returns
`{"deleted": [...], "kept": [...], "skipped": [(dir, reason), ...]}`.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest

import sats_seal as L

try:
    import pack_bubble as P
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"pack_bubble did not import: {exc}")


def make_tree(base: str) -> str:
    """A source tree with three files, a nested file, and four directories that must be excluded."""
    src = os.path.join(base, "src")
    os.makedirs(os.path.join(src, "docs"), exist_ok=True)
    open(os.path.join(src, "README.md"), "w", encoding="utf-8").write("# bubble\n")
    open(os.path.join(src, "code.py"), "w", encoding="utf-8").write("print(1)\n")
    open(os.path.join(src, "docs", "plan.md"), "w", encoding="utf-8").write("plan\n")
    for junk in ("work", "results", "__pycache__", ".git"):
        d = os.path.join(src, junk)
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "junk.txt"), "w", encoding="utf-8").write("excluded\n")
    return src


def tree_files(root: str) -> list[str]:
    out = []
    for dirpath, _dirs, names in os.walk(root):
        for n in names:
            out.append(os.path.relpath(os.path.join(dirpath, n), root).replace(os.sep, "/"))
    return sorted(out)


def manifest_of(pack_dir: str) -> dict:
    with open(os.path.join(pack_dir, "manifest.json"), encoding="utf-8") as fh:
        return json.load(fh)


class PackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="g2-")
        self.src = make_tree(self.tmp)
        self.out = os.path.join(self.tmp, "nightly")
        os.makedirs(self.out, exist_ok=True)
        self.priv, self.pub = L.write_keypair(os.path.join(self.tmp, "k"))
        self.pack = P.build_pack(self.src, self.out, priv_key=self.priv, pub_key=self.pub,
                                 date="2026-12-01")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- the pack --------------------------------------------------------

    def test_pack_is_built_signed_and_verifies(self) -> None:
        self.assertTrue(self.pack["ok"])
        self.assertEqual(self.pack["date"], "2026-12-01")
        self.assertEqual(self.pack["pack_dir"], os.path.join(self.out, "2026-12-01"))
        for name in ("tree", "manifest.json", "manifest.sig"):
            self.assertTrue(os.path.exists(os.path.join(self.pack["pack_dir"], name)), "pack lacks " + name)
        res = P.verify_pack(self.pack["pack_dir"], self.pub)
        self.assertTrue(res["ok"], res["reasons"])

    def test_excluded_directories_are_not_copied(self) -> None:
        copied = tree_files(os.path.join(self.pack["pack_dir"], "tree"))
        for junk in ("work", "results", "__pycache__", ".git"):
            self.assertFalse(any(p.startswith(junk + "/") for p in copied), junk + " was copied")
        self.assertEqual(copied, ["README.md", "code.py", "docs/plan.md"])

    def test_manifest_covers_every_copied_file(self) -> None:
        m = manifest_of(self.pack["pack_dir"])
        paths = [f["path"] for f in m["files"]]
        self.assertEqual(paths, tree_files(os.path.join(self.pack["pack_dir"], "tree")))
        self.assertEqual(m["file_count"], len(paths))
        self.assertEqual(m["version"], 1)
        self.assertEqual(m["total_bytes"], sum(f["size"] for f in m["files"]))

    def test_manifest_hashes_are_real(self) -> None:
        import hashlib
        m = manifest_of(self.pack["pack_dir"])
        for f in m["files"]:
            with open(os.path.join(self.pack["pack_dir"], "tree", f["path"]), "rb") as fh:
                blob = fh.read()
            self.assertEqual(f["sha256"], hashlib.sha256(blob).hexdigest(), f["path"])
            self.assertEqual(f["size"], len(blob), f["path"])

    # ---- the attacks -----------------------------------------------------

    def test_a_changed_file_is_caught_and_named(self) -> None:
        target = os.path.join(self.pack["pack_dir"], "tree", "code.py")
        open(target, "a", encoding="utf-8").write("# tampered\n")
        res = P.verify_pack(self.pack["pack_dir"], self.pub)
        self.assertFalse(res["ok"])
        self.assertTrue(any("code.py" in r for r in res["reasons"]), res["reasons"])

    def test_a_deleted_file_is_caught_and_named(self) -> None:
        os.remove(os.path.join(self.pack["pack_dir"], "tree", "docs", "plan.md"))
        res = P.verify_pack(self.pack["pack_dir"], self.pub)
        self.assertFalse(res["ok"])
        self.assertTrue(any("plan.md" in r for r in res["reasons"]), res["reasons"])

    def test_an_added_file_is_caught(self) -> None:
        open(os.path.join(self.pack["pack_dir"], "tree", "extra.txt"), "w", encoding="utf-8").write("hi\n")
        res = P.verify_pack(self.pack["pack_dir"], self.pub)
        self.assertFalse(res["ok"])
        self.assertTrue(any("extra.txt" in r for r in res["reasons"]), res["reasons"])

    def test_a_bad_signature_is_caught(self) -> None:
        sig = os.path.join(self.pack["pack_dir"], "manifest.sig")
        with open(sig, encoding="utf-8") as fh:
            hexed = fh.read().strip()
        with open(sig, "w", encoding="utf-8") as fh:
            fh.write(("00" * (len(hexed) // 2)))
        res = P.verify_pack(self.pack["pack_dir"], self.pub)
        self.assertFalse(res["ok"], "a zeroed signature verified")
        self.assertEqual(len(res["reasons"]) > 0, True)

    # ---- safety ----------------------------------------------------------

    def test_building_the_same_date_twice_is_refused(self) -> None:
        with self.assertRaises(P.PackError):
            P.build_pack(self.src, self.out, priv_key=self.priv, pub_key=self.pub, date="2026-12-01")

    def test_prune_keeps_the_newest_and_never_deletes_an_unverified_pack(self) -> None:
        for day in ("2026-11-27", "2026-11-28", "2026-11-29", "2026-11-30"):
            P.build_pack(self.src, self.out, priv_key=self.priv, pub_key=self.pub, date=day)
        # damage the oldest pack so it no longer verifies
        victim = os.path.join(self.out, "2026-11-27", "tree", "code.py")
        open(victim, "a", encoding="utf-8").write("# broken\n")
        res = P.prune(self.out, self.pub, keep=2)
        self.assertIn(os.path.join(self.out, "2026-12-01"), res["kept"])
        self.assertIn(os.path.join(self.out, "2026-11-30"), res["kept"])
        self.assertFalse(os.path.exists(os.path.join(self.out, "2026-11-29")), "an old pack was kept")
        self.assertTrue(os.path.exists(os.path.join(self.out, "2026-11-27")),
                        "an unverified pack was deleted")
        self.assertTrue(any("2026-11-27" in d for d, _r in res["skipped"]) or
                        any("2026-11-27" in str(s) for s in res["skipped"]), res["skipped"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
